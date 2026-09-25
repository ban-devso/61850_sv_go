package analysis

import (
	"slices"

	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// Группа «межпотоковые» [02, 3.4]: CAPTURE_LOSS (разрывы, совпавшие
// в окне CaptureLossWindow у доли потоков файла) — этот файл —
// и SMPCNT0_PHASE (фаза φ, phase.go). Файлы принадлежат группе.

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
