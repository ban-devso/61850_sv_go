package analysis

import (
	"math"
	"slices"

	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// Группа «межпотоковые» [02, 3.4]: CAPTURE_LOSS (разрывы, совпавшие
// в окне CaptureLossWindow у доли потоков файла) и SMPCNT0_PHASE (фаза φ).
// Файл принадлежит группе.

// nsPerSec — наносекунд в секунде: φ берётся по модулю 1 с.
const nsPerSec int64 = 1e9

// crossEngine — состояние группы на уровне движка.
type crossEngine struct {
	// mark — поколение отметок captureStream.mark: подсчёт различных потоков
	// в окне совпадения без карты.
	mark uint32
}

// ---------------------------------------------------------------------------
// CAPTURE_LOSS [02, 3.4], [05, 11.4], [PLAN 2.4, уточнения п. 2]
//
// Разрывы SMPCNT_GAP и STREAM_LOST задерживаются в очереди файла (псевдофайла
// объединённых потоков) и упорядочиваются по метке конца разрыва EndTS —
// первого кадра после разрыва. Потеря в буфере захвата обрывает все потоки
// файла сразу, и захват возобновляется для всех одновременно, поэтому кадры
// после разрыва у всех потоков приходят в пределах окна. Событие разрыва
// строится на кадре после разрыва, так что EndTS — момент, когда оно известно:
// очередь хранит только разрывы последнего окна (плюс задержку прогрева).
//
// Окно совпадения открывает самый ранний задержанный разрыв a: в него входят
// разрывы очереди с EndTS ≤ a.EndTS + CaptureLossWindow. Окно решается, когда
// водяной знак файла прошёл его конец (все разрывы окна уже пришли), или
// в crossFinish. Если в окне разрывы у n различных потоков и n ≥
// CaptureLossMinStreams и n ≥ CaptureLossShare · активных потоков файла, все
// разрывы окна становятся CAPTURE_LOSS; иначе в приёмник уходит только a
// как был, и следующее окно открывает следующий разрыв (скользящее окно:
// разрыв переклассифицируется, если он попадает хоть в одно подходящее окно,
// начатое разрывом). Исключение — разрыв a, начавшийся в первые
// StartArtifact файла: он становится CAPTURE_LOSS с артефактом старта, даже
// если окно не набрало CaptureLossMinStreams потоков или доли [PLAN,
// уточнения п. 9]; остальные разрывы окна решаются своими окнами.
//
// Активные потоки — потоки файла, начавшиеся до конца разрыва a и имевшие
// кадр не раньше его начала (замолчавший раньше поток в разрыве участвовать
// не может); потоки, начавшиеся позже, не считаются.

// pendingGap — задержанный разрыв потока s.
type pendingGap struct {
	ev Event
	s  *stream
}

// crossFile — состояние группы на уровне файла.
type crossFile struct {
	// pending — задержанные разрывы по возрастанию EndTS.
	pending []pendingGap
	// wm — наибольший водяной знак файла, при котором решались окна.
	wm int64

	clusters, losses uint64
	start            bool
}

// captureStream — состояние CAPTURE_LOSS на уровне потока.
type captureStream struct {
	mark   uint32
	losses uint64
	start  bool
}

// CaptureMetrics — метрики потерь захвата в StreamMetrics.Capture.
type CaptureMetrics struct {
	// Losses — разрывов потока, переклассифицированных в CAPTURE_LOSS.
	Losses uint64 `json:"losses"`
	// StartArtifact — среди них есть артефакт старта захвата (разрыв
	// в первые Config.StartArtifact файла) [02, 3.5].
	StartArtifact bool `json:"start_artifact"`
}

// CaptureFileMetrics — метрики потерь захвата в FileInfo.Capture.
type CaptureFileMetrics struct {
	// Clusters — число потерь захвата (окон совпадения разрывов).
	Clusters uint64 `json:"clusters"`
	// Losses — событий CAPTURE_LOSS (разрывов потоков в этих окнах).
	Losses uint64 `json:"losses"`
	// StartArtifact — есть потеря в первые Config.StartArtifact файла.
	StartArtifact bool `json:"start_artifact"`
}

// gapEvent принимает все события разрывов потока (SMPCNT_GAP, STREAM_LOST,
// WHOLE_SECOND_SKIP, PUBLISHER_PAUSE) от группы «время». PUBLISHER_PAUSE
// и WHOLE_SECOND_SKIP уходят в приёмник сразу [PLAN, уточнения п. 2];
// SMPCNT_GAP и STREAM_LOST задерживаются до решения окна совпадения
// (см. выше). ev после возврата не используется.
func (e *Engine) gapEvent(s *stream, ev *Event) {
	if ev.Code != CodeSmpCntGap && ev.Code != CodeStreamLost {
		e.emit(ev)
		return
	}
	cf := &s.fs.cross
	i := len(cf.pending)
	for i > 0 && cf.pending[i-1].ev.EndTS > ev.EndTS {
		i--
	}
	cf.pending = slices.Insert(cf.pending, i, pendingGap{ev: *ev, s: s})
}

// crossOnFileFrame вызывается последним шагом Feed на каждый кадр файла
// (SV и не SV), когда все потоки уже обработали кадр: решает окна, конец
// которых прошёл водяной знак файла, и так же — окна псевдофайла
// объединённых потоков по его водяному знаку.
func (e *Engine) crossOnFileFrame(fs *fileState, _ *capture.Frame) {
	if len(fs.cross.pending) > 0 {
		e.crossRelease(fs, false)
	}
	if len(e.comb.cross.pending) > 0 {
		e.crossRelease(&e.comb, false)
	}
}

// crossFinish вызывается в Finish после phaseFinish: решение всех
// оставшихся окон.
func (e *Engine) crossFinish() {
	for _, fs := range e.files {
		e.crossRelease(fs, true)
	}
	e.crossRelease(&e.comb, true)
}

// crossRelease решает окна совпадения файла fs, конец которых прошёл
// водяной знак; при final — все.
func (e *Engine) crossRelease(fs *fileState, final bool) {
	cf := &fs.cross
	w := e.cfg.CaptureLossWindow.Nanoseconds()
	if !final {
		// Водяной знак может убывать с метками назад; окна решаются по
		// наибольшему.
		cf.wm = max(cf.wm, e.watermark(fs))
	}
	for len(cf.pending) > 0 {
		if !final && cf.pending[0].ev.EndTS+w >= cf.wm {
			return
		}
		k := e.crossWindow(fs, w)
		n := len(cf.pending) - k
		copy(cf.pending, cf.pending[k:])
		clear(cf.pending[n:])
		cf.pending = cf.pending[:n]
	}
}

// crossWindow решает окно, открытое первым разрывом очереди файла fs,
// выпускает его события и возвращает, сколько разрывов из начала очереди
// выпущено.
func (e *Engine) crossWindow(fs *fileState, w int64) int {
	cf := &fs.cross
	a := &cf.pending[0].ev
	k := 1
	for k < len(cf.pending) && cf.pending[k].ev.EndTS <= a.EndTS+w {
		k++
	}
	e.cross.mark++
	n := 0
	for i := range cf.pending[:k] {
		if s := cf.pending[i].s; s.capture.mark != e.cross.mark {
			s.capture.mark = e.cross.mark
			n++
		}
	}
	active := max(activeStreams(fs, a), n)
	if n < e.cfg.CaptureLossMinStreams || float64(n) < e.cfg.CaptureLossShare*float64(active) {
		if a.StartTS < fs.firstTS+e.cfg.StartArtifact.Nanoseconds() {
			// Одиночный разрыв в первые StartArtifact файла — артефакт
			// старта захвата [PLAN, уточнения п. 9].
			e.captureLoss(fs, cf.pending[:1])
			return 1
		}
		e.emit(a)
		return 1
	}
	e.captureLoss(fs, cf.pending[:k])
	return k
}

// activeStreams — число потоков файла, начавшихся до конца разрыва a
// и имевших кадр не раньше его начала.
func activeStreams(fs *fileState, a *Event) int {
	n := 0
	for _, s := range fs.streams {
		if s.firstTS < a.EndTS && s.lastTS >= a.StartTS {
			n++
		}
	}
	return n
}

// captureLoss заменяет разрывы окна событиями CAPTURE_LOSS (по одному на
// разрыв потока, с его кадрами, Dt и оценками потерь) и выпускает их по
// времени начала.
func (e *Engine) captureLoss(fs *fileState, gaps []pendingGap) {
	slices.SortStableFunc(gaps, func(x, y pendingGap) int {
		switch {
		case x.ev.StartTS < y.ev.StartTS:
			return -1
		case x.ev.StartTS > y.ev.StartTS:
			return 1
		default:
			return 0
		}
	})
	cf := &fs.cross
	cf.clusters++
	startEnd := fs.firstTS + e.cfg.StartArtifact.Nanoseconds()
	for i := range gaps {
		g := &gaps[i]
		ev := &g.ev
		ev.Code, ev.Severity = CodeCaptureLoss, CodeCaptureLoss.DefaultSeverity()
		if ev.StartTS < startEnd {
			ev.Flags |= FlagStartArtifact
			cf.start, g.s.capture.start = true, true
		}
		cf.losses++
		g.s.capture.losses++
		e.emit(ev)
	}
}

// fill заполняет метрики потерь захвата потока.
func (c *captureStream) fill(m *CaptureMetrics) {
	m.Losses, m.StartArtifact = c.losses, c.start
}

// fill заполняет метрики потерь захвата файла.
func (c *crossFile) fill(m *CaptureFileMetrics) {
	m.Clusters, m.Losses, m.StartArtifact = c.clusters, c.losses, c.start
}

// ---------------------------------------------------------------------------
// SMPCNT0_PHASE [02, 3.4], [05, 11.5], [PLAN 2.4, уточнения п. 3–4]
//
// φ кадра = (t_кадра − smpCnt_последнего_ASDU / частота) mod 1 с — по кадрам
// с smpSynch ≠ 0 (последнего ASDU), без меток назад и smpCnt ≥ частоты.
//
// φ потока — медиана по гистограмме, развёрнутой около оценки φ0 (медиана
// первых phaseInitN отсчётов): точная часть ±phaseFineHalf мкс с корзиной
// 1 мкс, грубая — весь круг ±0,5 с с корзиной 1 мс (медиана вне точной
// части — с точностью 1 мс). min/max — точные, развёрнутые около φ0.
//
// Скачок φ: круговое среднее φ в окнах PhaseWindow по времени захвата;
// окно учитывается, если в нём не меньше PhaseWindowMinShare номинального
// числа кадров (окна с секундной паузой пропускаются). Окно сравнивается
// с двумя предыдущими учтёнными: скачок внутри окна делит сдвиг между
// соседними окнами, а через одно окно виден целиком. Отличие > PhaseWarn → W
// с FlagPhaseJump; следующие два окна после скачка событий не дают (один
// скачок — одно событие).
//
// Сравнение в phaseFinish — см. phaseVerdict.

const (
	// phaseInitN — отсчётов для оценки центра развёртки φ0.
	phaseInitN = 16
	// Точная часть гистограммы: ±phaseFineHalf корзин по phaseFineBin нс.
	phaseFineHalf = 4096
	phaseFineBins = 2 * phaseFineHalf
	phaseFineBin  = int64(1000)
	// Грубая часть: весь круг, phaseCoarseBins корзин по phaseCoarseBin нс.
	phaseCoarseBins = 1000
	phaseCoarseBin  = nsPerSec / phaseCoarseBins
)

// phaseHist — гистограмма отклонений φ от центра развёртки.
type phaseHist struct {
	fine   [phaseFineBins]uint32
	coarse [phaseCoarseBins]uint32
	// total — всех отсчётов; below — левее точной части, inFine — в ней.
	total, below, inFine uint64
}

// phaseWindow — окно кругового среднего φ.
type phaseWindow struct {
	start    int64 // начало окна по времени захвата
	n        uint32
	sin, cos float64
	// Кадры начала и конца окна (для события скачка).
	firstNum, lastNum uint64
	firstTS, lastTS   int64
}

// phaseStream — состояние фазы φ на уровне потока.
type phaseStream struct {
	n uint64
	// init — первые отсчёты до выбора центра развёртки ref.
	init  [phaseInitN]int64
	ninit int
	ref   int64
	hist  *phaseHist
	// lo, hi — наименьшее и наибольшее отклонение от ref.
	lo, hi int64
	// Кадры первого и последнего отсчёта.
	firstNum, lastNum uint64
	firstTS, lastTS   int64

	win phaseWindow
	// prev — φ двух последних учтённых окон (prev[0] — последнее), nprev —
	// сколько их есть; quiet — сколько ещё окон после скачка без событий.
	prev  [2]int64
	nprev int
	quiet int
	jumps uint32

	// med — медиана как отклонение от ref (после finish).
	med int64
}

// PhaseMetrics — метрики φ в StreamMetrics.Phase [02, 3.5], [05, 12.4].
type PhaseMetrics struct {
	// Samples — кадров, по которым считалась φ (smpSynch ≠ 0); 0 — φ нет.
	Samples uint64 `json:"samples"`
	// Median — медиана φ, нс, в [0, 1 с). Min и Max — крайние φ, нс,
	// развёрнутые около медианы (могут выйти за [0, 1 с)).
	Median int64 `json:"median_ns"`
	Min    int64 `json:"min_ns"`
	Max    int64 `json:"max_ns"`
	// Jumps — скачков φ (событий SMPCNT0_PHASE с FlagPhaseJump).
	Jumps uint32 `json:"jumps"`
}

// modSec приводит t к [0, 1 с).
func modSec(t int64) int64 {
	t %= nsPerSec
	if t < 0 {
		t += nsPerSec
	}
	return t
}

// wrapHalf приводит разность фаз d к [−0,5 с, 0,5 с).
func wrapHalf(d int64) int64 {
	return modSec(d+nsPerSec/2) - nsPerSec/2
}

// onFrame вызывается на каждый кадр потока после вывода частоты (последним
// из детекторов dispatch): накопление φ.
func (p *phaseStream) onFrame(e *Engine, s *stream, tr *frameTransition) {
	a := &tr.ASDUs[len(tr.ASDUs)-1]
	if a.SmpSynch == 0 || tr.Cur.Back || s.rate <= 0 || int(a.SmpCnt) >= s.rate {
		return
	}
	phi := modSec(tr.Cur.TS - int64(a.SmpCnt)*nsPerSec/int64(s.rate))
	p.add(e, s, tr.Cur, phi)
}

// add учитывает отсчёт φ кадра fr.
func (p *phaseStream) add(e *Engine, s *stream, fr *frameObs, phi int64) {
	if p.n == 0 {
		p.firstNum, p.firstTS = fr.Num, fr.TS
		p.win.start = fr.TS
	}
	p.n++
	p.lastNum, p.lastTS = fr.Num, fr.TS
	p.window(e, s, fr, phi)
	if p.hist != nil {
		p.insert(phi)
		return
	}
	p.init[p.ninit] = phi
	p.ninit++
	if p.ninit == phaseInitN {
		p.settle()
	}
}

// settle выбирает центр развёртки — медиану первых отсчётов — и переносит
// их в гистограмму.
func (p *phaseStream) settle() {
	v := p.init[:p.ninit]
	base := v[0]
	for i := range v {
		v[i] = base + wrapHalf(v[i]-base)
	}
	slices.Sort(v)
	p.ref = modSec(v[(len(v)-1)/2])
	p.hist = new(phaseHist)
	for _, phi := range v {
		p.insert(modSec(phi))
	}
	p.ninit = 0
}

// insert кладёт отсчёт φ в гистограмму.
func (p *phaseStream) insert(phi int64) {
	h := p.hist
	d := wrapHalf(phi - p.ref)
	if h.total == 0 {
		p.lo, p.hi = d, d
	}
	h.total++
	p.lo, p.hi = min(p.lo, d), max(p.hi, d)
	h.coarse[(d+nsPerSec/2)/phaseCoarseBin]++
	const half = phaseFineHalf * phaseFineBin
	switch {
	case d < -half:
		h.below++
	case d < half:
		h.fine[(d+half)/phaseFineBin]++
		h.inFine++
	}
}

// median возвращает медиану (нижнюю) как отклонение от ref.
func (h *phaseHist) median(n uint64) int64 {
	k := (n - 1) / 2
	if k >= h.below && k < h.below+h.inFine {
		c := h.below
		for i, v := range h.fine {
			if c += uint64(v); c > k {
				return int64(i-phaseFineHalf)*phaseFineBin + phaseFineBin/2
			}
		}
	}
	var c uint64
	for i, v := range h.coarse {
		if c += uint64(v); c > k {
			return int64(i)*phaseCoarseBin - nsPerSec/2 + phaseCoarseBin/2
		}
	}
	return 0
}

// window накапливает круговое среднее φ в окне PhaseWindow и закрывает
// окно, когда кадр fr вышел за его конец.
func (p *phaseStream) window(e *Engine, s *stream, fr *frameObs, phi int64) {
	span := e.cfg.PhaseWindow.Nanoseconds()
	if span <= 0 {
		return
	}
	w := &p.win
	if fr.TS >= w.start+span {
		p.closeWindow(e, s)
		*w = phaseWindow{start: w.start + (fr.TS-w.start)/span*span}
	}
	if w.n == 0 {
		w.firstNum, w.firstTS = fr.Num, fr.TS
	}
	w.n++
	w.lastNum, w.lastTS = fr.Num, fr.TS
	sin, cos := math.Sincos(2 * math.Pi * float64(phi) / float64(nsPerSec))
	w.sin += sin
	w.cos += cos
}

// closeWindow учитывает окно, если в нём достаточно кадров, и сравнивает
// его среднее с предыдущим учтённым окном.
func (p *phaseStream) closeWindow(e *Engine, s *stream) {
	w := &p.win
	perWin := float64(e.cfg.PhaseWindow.Nanoseconds()) * float64(s.rate) /
		(float64(max(s.noASDU, 1)) * float64(nsPerSec))
	if w.n == 0 || float64(w.n) < e.cfg.PhaseWindowMinShare*perWin {
		return
	}
	mean := math.Atan2(w.sin, w.cos) / (2 * math.Pi) * float64(nsPerSec)
	cur := modSec(int64(math.Round(mean)))
	ref, d := p.jumpFrom(cur)
	p.prev[1], p.prev[0] = p.prev[0], cur
	p.nprev = min(p.nprev+1, len(p.prev))
	if p.quiet > 0 {
		p.quiet--
		return
	}
	if abs64(d) <= e.cfg.PhaseWarn.Nanoseconds() || s.combined {
		return
	}
	p.jumps++
	p.quiet = len(p.prev)
	ev := Event{
		Stream: s.key, Source: s.src,
		Code: CodeSmpCnt0Phase, Severity: Warning,
		StartFrame: w.firstNum, EndFrame: w.lastNum,
		StartTS: w.firstTS, EndTS: w.lastTS,
		Count:  1,
		Before: ref, After: ref + d,
		Flags: FlagPhaseJump,
	}
	if e.periodMultiple(abs64(d), s.rate) {
		ev.Flags |= FlagSamplePeriodMultiple
	}
	e.emit(&ev)
}

// jumpFrom возвращает φ предыдущего учтённого окна, от которого сдвиг до
// cur наибольший, и этот сдвиг; без предыдущих окон — cur и 0.
func (p *phaseStream) jumpFrom(cur int64) (ref, d int64) {
	ref = cur
	for _, v := range p.prev[:p.nprev] {
		if dv := wrapHalf(cur - v); abs64(dv) > abs64(d) {
			ref, d = v, dv
		}
	}
	return ref, d
}

// finish закрывает последнее окно и считает медиану.
func (p *phaseStream) finish(e *Engine, s *stream) {
	if p.n == 0 {
		return
	}
	p.closeWindow(e, s)
	if p.hist == nil {
		p.settle()
	}
	p.med = min(max(p.hist.median(p.n), p.lo), p.hi)
}

// phi возвращает медиану φ потока в [0, 1 с).
func (p *phaseStream) phi() int64 {
	return modSec(p.ref + p.med)
}

// phaseFinish вызывается в Finish после syncFinish: медианы φ потоков
// и сравнение синхронных потоков каждого файла (объединённые потоки
// в сравнении не участвуют: они повторяют потоки своих файлов).
func (e *Engine) phaseFinish() {
	for _, s := range e.order {
		s.phase.finish(e, s)
	}
	var group []*stream
	var vals []int64
	for _, fs := range e.files {
		group = group[:0]
		for _, s := range fs.streams {
			if s.phase.n > 0 {
				group = append(group, s)
			}
		}
		vals = e.phaseGroup(group, vals)
	}
}

// phaseGroup сравнивает φ синхронных потоков файла. φ разворачиваются
// около φ первого потока; опорное значение m — нижняя медиана φ группы,
// размах — max − min. Для каждого потока d = φ − m, вывод — phaseVerdict.
// vals — буфер для переиспользования.
func (e *Engine) phaseGroup(group []*stream, vals []int64) []int64 {
	if len(group) < 2 {
		return vals
	}
	vals = vals[:0]
	base := group[0].phase.phi()
	for _, s := range group {
		vals = append(vals, base+wrapHalf(s.phase.phi()-base))
	}
	sorted := slices.Sorted(slices.Values(vals))
	m := sorted[(len(sorted)-1)/2]
	spread := sorted[len(sorted)-1] - sorted[0]
	for i, s := range group {
		d := vals[i] - m
		sev, flags, ok := e.phaseVerdict(d, spread, s.rate)
		if !ok {
			continue
		}
		p := &s.phase
		ev := Event{
			Stream: s.key, Source: s.src,
			Code: CodeSmpCnt0Phase, Severity: sev,
			StartFrame: p.firstNum, EndFrame: p.lastNum,
			StartTS: p.firstTS, EndTS: p.lastTS,
			Count:  1,
			Before: modSec(m), After: modSec(m) + d,
			Flags: flags,
		}
		e.emit(&ev)
	}
	return vals
}

// phaseVerdict решает, попадает ли поток с отклонением d от медианы группы
// в событие [02, 3.4], [PLAN, уточнения п. 4]:
//
//   - размах > PhaseError и |d| > PhaseError/2 — E;
//   - размах > PhaseWarn и |d| > PhaseWarn/2 — W;
//   - |d| кратно периоду отсчёта (periodMultiple) — W.
//
// Размах задаёт серьёзность группы, а в событие попадают потоки, далёкие от
// медианы больше чем на половину порога: при размахе больше порога такой
// поток есть всегда, а потоки основной группы (|d| мал) не попадают.
// Кратность периоду ставит FlagSamplePeriodMultiple и в E/W по размаху.
func (e *Engine) phaseVerdict(d, spread int64, rate int) (Severity, EventFlags, bool) {
	ad := abs64(d)
	var flags EventFlags
	mult := e.periodMultiple(ad, rate)
	if mult {
		flags |= FlagSamplePeriodMultiple
	}
	perr, pwarn := e.cfg.PhaseError.Nanoseconds(), e.cfg.PhaseWarn.Nanoseconds()
	switch {
	case spread > perr && ad > perr/2:
		return Error, flags, true
	case spread > pwarn && ad > pwarn/2, mult:
		return Warning, flags, true
	default:
		return Info, 0, false
	}
}

// periodMultiple сообщает, что расхождение ad ≥ 0 отличается от целого
// числа k ≥ 1 периодов отсчёта 1/rate не больше PhasePeriodTol.
func (e *Engine) periodMultiple(ad int64, rate int) bool {
	if rate <= 0 {
		return false
	}
	period := float64(nsPerSec) / float64(rate)
	k := math.Round(float64(ad) / period)
	return k >= 1 && math.Abs(float64(ad)-k*period) <= float64(e.cfg.PhasePeriodTol.Nanoseconds())
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// fill заполняет метрики φ.
func (p *phaseStream) fill(m *PhaseMetrics) {
	if p.n == 0 {
		return
	}
	med := p.phi()
	*m = PhaseMetrics{
		Samples: p.n,
		Median:  med,
		Min:     med - (p.med - p.lo),
		Max:     med + (p.hi - p.med),
		Jumps:   p.jumps,
	}
}
