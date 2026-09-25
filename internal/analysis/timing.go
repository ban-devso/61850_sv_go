package analysis

import (
	"math/bits"

	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// Группа «время»: CAPTURE_TIME_BACK (уровень файла), TIME_JITTER
// с агрегацией, гистограмма интервалов (p50/p99/min/max) [02, 3.4, 3.5].
// Классификатор разрывов — gap.go. Файл принадлежит группе «время».

// timingEngine — состояние группы на уровне движка.
type timingEngine struct{} //nolint:unused // заготовка группы

// timingFile — состояние группы на уровне файла.
type timingFile struct {
	backs   uint64
	maxBack int64

	// common — задержки TIME_JITTER файла для флага общей причины
	// (jitter_common.go).
	common jitterFile
}

// timingStream — состояние группы на уровне потока.
type timingStream struct {
	hist   dtHist
	negDt  uint64
	jitter uint64

	// Открытое окно агрегации TIME_JITTER: событие копится до выхода
	// перехода за JitterAggregate от начала окна.
	win     Event
	winOpen bool
	winDev  int64 // худшее |dt − Δt_frame| окна

	// common — сопоставление задержек окна с другими потоками файла
	// (флаг общей причины, jitter_common.go).
	common jitterStream
}

// TimingMetrics — метрики группы в StreamMetrics.Timing: статистика
// интервалов между кадрами потока и паузы [02, 3.5], [05, 12.4], [PLAN 2.6].
// Все длительности — в нс.
type TimingMetrics struct {
	// Intervals — интервалов в статистике: dt > 0 без кадров с меткой
	// назад и без пауз (dt > k·Δt_frame), паузы описаны отдельно; задержка
	// кадра без потерь по счётчику — не пауза [PLAN, уточнения п. 7].
	Intervals uint64 `json:"intervals"`
	// DtMin, DtMax — точные; DtP50, DtP99 — по гистограмме (погрешность
	// не больше половины корзины, ≤ 1/256 значения).
	DtMin int64 `json:"dt_min_ns"`
	DtMax int64 `json:"dt_max_ns"`
	DtP50 int64 `json:"dt_p50_ns"`
	DtP99 int64 `json:"dt_p99_ns"`
	// Histogram — непустые корзины гистограммы интервалов по возрастанию.
	Histogram []HistBin `json:"histogram"`

	// Jitter — переходов, превысивших порог TIME_JITTER (с учётом всех
	// окон агрегации).
	Jitter uint64 `json:"jitter"`
	// Pauses — пауз (dt > k·Δt_frame, в том числе позже признанных потерями
	// захвата, без задержек кадра при непрерывном smpCnt); PauseTime — суммарное время без потока Σ(dt − Δt_frame);
	// WholeSecondPauses — из них пауз в целые секунды (|dt − N с| <
	// WholeSecondTol, N ≥ 1).
	Pauses            uint64 `json:"pauses"`
	PauseTime         int64  `json:"pause_time_ns"`
	WholeSecondPauses uint64 `json:"whole_second_pauses"`
	// NegativeDt — переходов с dt < 0 (метка кадра назад).
	NegativeDt uint64 `json:"negative_dt"`
	// JitterCommon — из Jitter задержек, совпавших с задержками многих
	// потоков файла (общая причина, jitter_common.go).
	JitterCommon uint64 `json:"jitter_common"`
}

// HistBin — корзина гистограммы интервалов [Lo, Hi) нс с числом N.
type HistBin struct {
	Lo int64  `json:"lo_ns"`
	Hi int64  `json:"hi_ns"`
	N  uint64 `json:"n"`
}

// TimingFileMetrics — метрики группы в FileInfo.Timing.
type TimingFileMetrics struct {
	// TimeBack — кадров с меткой меньше предыдущей (событий
	// CAPTURE_TIME_BACK); MaxBack — наибольший откат метки, нс.
	TimeBack uint64 `json:"time_back"`
	MaxBack  int64  `json:"max_back_ns"`
}

// onFileFrame вызывается на каждый кадр файла (SV и не SV) первым шагом
// Feed, после учёта метки: back — метка меньше предыдущей метки файла
// (fs.prevTS — предыдущая, fs.lastTS — текущая). Событие — fs.event.
//
// CAPTURE_TIME_BACK (W) — одно событие на кадр с меткой назад: Before —
// метка предыдущего кадра файла, After — этого, Dt — их разность (< 0)
// [02, 3.4], [05, 11.1].
func (e *Engine) onFileFrame(fs *fileState, cf *capture.Frame, back bool) {
	if !back {
		return
	}
	ev := fs.event(CodeCaptureTimeBack, cf)
	ev.Before, ev.After, ev.Dt = fs.prevTS, cf.TS, cf.TS-fs.prevTS
	fs.timing.backs++
	fs.timing.maxBack = max(fs.timing.maxBack, -ev.Dt)
	e.emit(&ev)
}

// onTransition вызывается на каждый переход кадров потока после
// gap.onTransition: статистика интервалов и TIME_JITTER.
//
// Временные детекторы не видят переходы с непригодным dt (dt ≤ 0, метка
// назад у одного из кадров). Паузы (dt > k·Δt_frame) в гистограмму не
// идут. TIME_JITTER — |dt − Δt_frame| ≥ max(JitterMin, Δt_frame) на
// переходе, не ставшем событием разрыва [02, 3.4], [05, 11.6].
func (t *timingStream) onTransition(e *Engine, s *stream, tr *frameTransition) {
	if tr.Dt < 0 {
		t.negDt++
	}
	if !s.gap.timeOK {
		return
	}
	if !s.gap.pause {
		t.hist.add(tr.Dt)
	}
	if s.gap.event {
		return
	}
	dev := tr.Dt - tr.FrameDt
	if dev < 0 {
		dev = -dev
	}
	if dev < max(e.cfg.JitterMin.Nanoseconds(), tr.FrameDt) {
		return
	}
	t.jitter++
	t.addJitter(e, s, tr, dev)
}

// addJitter добавляет переход с джиттером в окно агрегации потока: окно
// длиной JitterAggregate от первого перехода; переход за окном закрывает
// его (событие с Count переходов, худшим dt в Dt, наименьшим и наибольшим
// dt в Before и After) и открывает новое.
func (t *timingStream) addJitter(e *Engine, s *stream, tr *frameTransition, dev int64) {
	if t.winOpen && tr.Cur.TS-t.win.StartTS < e.cfg.JitterAggregate.Nanoseconds() {
		t.win.Count++
		t.win.EndFrame, t.win.EndTS = tr.Cur.Num, tr.Cur.TS
		t.win.Before, t.win.After = min(t.win.Before, tr.Dt), max(t.win.After, tr.Dt)
		if dev > t.winDev {
			t.win.Dt, t.winDev = tr.Dt, dev
		}
		e.jitterNote(s, tr)
		return
	}
	t.flushJitter(e, s)
	t.win = tr.event(s, CodeTimeJitter)
	t.win.SeqGap = 0
	t.win.Before, t.win.After = tr.Dt, tr.Dt
	t.winDev, t.winOpen = dev, true
	t.common.jitterOpen()
	e.jitterNote(s, tr)
}

// flushJitter отдаёт открытое окно TIME_JITTER потока s в приёмник через
// сопоставление задержек (флаг общей причины, jitter_common.go).
func (t *timingStream) flushJitter(e *Engine, s *stream) {
	if t.winOpen {
		t.winOpen = false
		e.jitterClose(s, &t.win)
	}
}

// timingFinish вызывается в Finish после counterFinish: решает задержки,
// ждущие сопоставления, и закрывает окна TIME_JITTER.
func (e *Engine) timingFinish() {
	e.jitterFinish()
	for _, s := range e.order {
		s.timing.flushJitter(e, s)
	}
}

// fill заполняет метрики потока.
func (t *timingStream) fill(m *TimingMetrics) {
	h := &t.hist
	m.Intervals = h.n
	if h.n > 0 {
		m.DtMin, m.DtMax = h.min, h.max
		m.DtP50, m.DtP99 = h.quantile(0.5), h.quantile(0.99)
		m.Histogram = h.bins()
	}
	m.Jitter, m.NegativeDt = t.jitter, t.negDt
	m.JitterCommon = t.common.total
}

// fill заполняет метрики файла.
func (t *timingFile) fill(m *TimingFileMetrics) {
	m.TimeBack, m.MaxBack = t.backs, t.maxBack
}

// Гистограмма интервалов с фиксированными логарифмически-линейными
// корзинами (как HDR): значения < 2^histBits нс — по 1 нс, дальше каждая
// октава [2^L, 2^(L+1)) делится на histSub равных корзин. Ширина корзины
// не больше 1/histSub значения (≈ 1 мкс при 250 мкс). Значения от
// 2^histMaxLen нс (≈ 37 мин) попадают в последнюю корзину.
const (
	histBits   = 8
	histSub    = 1 << (histBits - 1)
	histMaxLen = 41
	histBins   = (histMaxLen-histBits)*histSub + 2*histSub
)

// dtHist — потоковая гистограмма интервалов: min/max точно, квантили по
// корзинам, без хранения значений [PLAN 2.6].
type dtHist struct {
	counts   [histBins]uint32
	n        uint64
	min, max int64
}

// histIndex возвращает корзину значения v ≥ 0.
func histIndex(v int64) int {
	if v < 0 {
		v = 0
	}
	u := min(uint64(v), 1<<histMaxLen-1)
	if u < 1<<histBits {
		return int(u)
	}
	e := bits.Len64(u) - histBits
	return e*histSub + int(u>>e) //nolint:gosec // u>>e < 2^histBits
}

// histBounds возвращает границы корзины i: [lo, hi).
func histBounds(i int) (lo, hi int64) {
	if i < 1<<histBits {
		return int64(i), int64(i) + 1
	}
	e := i/histSub - 1
	m := int64(i - e*histSub)
	return m << e, (m + 1) << e
}

// add учитывает интервал v > 0.
func (h *dtHist) add(v int64) {
	if h.n == 0 || v < h.min {
		h.min = v
	}
	if h.n == 0 || v > h.max {
		h.max = v
	}
	h.n++
	h.counts[histIndex(v)]++
}

// quantile возвращает квантиль q ∈ [0, 1]: середину корзины значения
// с рангом ⌈q·n⌉, ограниченную [min, max].
func (h *dtHist) quantile(q float64) int64 {
	if h.n == 0 {
		return 0
	}
	rank := uint64(q * float64(h.n))
	if float64(rank) < q*float64(h.n) {
		rank++
	}
	rank = min(max(rank, 1), h.n)
	var acc uint64
	for i, c := range h.counts {
		acc += uint64(c)
		if acc >= rank {
			lo, hi := histBounds(i)
			return min(max(lo+(hi-lo)/2, h.min), h.max)
		}
	}
	return h.max
}

// bins возвращает непустые корзины по возрастанию (аллоцирует; вызывается
// в Finish).
func (h *dtHist) bins() []HistBin {
	var out []HistBin
	for i, c := range h.counts {
		if c == 0 {
			continue
		}
		lo, hi := histBounds(i)
		out = append(out, HistBin{Lo: lo, Hi: hi, N: uint64(c)})
	}
	return out
}
