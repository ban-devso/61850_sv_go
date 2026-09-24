package analysis

import "github.com/ban-devso/61850_sv_go/internal/capture"

// Группа «межпотоковые» [02, 3.4]: CAPTURE_LOSS (разрывы, совпавшие
// в окне CaptureLossWindow у доли потоков файла) и SMPCNT0_PHASE (фаза φ).
// Файл принадлежит группе.

// crossEngine — состояние группы на уровне движка.
type crossEngine struct{} //nolint:unused // заготовка группы

// crossFile — состояние группы на уровне файла.
type crossFile struct{}

// phaseStream — состояние фазы φ на уровне потока.
type phaseStream struct{}

// captureStream — состояние CAPTURE_LOSS на уровне потока.
type captureStream struct{}

// PhaseMetrics — метрики φ в StreamMetrics.Phase (медиана, min, max).
type PhaseMetrics struct{}

// CaptureMetrics — метрики потерь захвата в StreamMetrics.Capture
// (признак артефакта старта).
type CaptureMetrics struct{}

// CaptureFileMetrics — метрики потерь захвата в FileInfo.Capture.
type CaptureFileMetrics struct{}

// gapEvent принимает все события разрывов потока (SMPCNT_GAP, STREAM_LOST,
// WHOLE_SECOND_SKIP, PUBLISHER_PAUSE) от группы «время». Здесь разрывы
// задерживаются на CaptureLossWindow по водяному знаку файла
// (e.watermark(s.fs)) и переклассифицируются в CAPTURE_LOSS; ev после
// возврата не используется. Заготовка сразу отдаёт событие в приёмник.
func (e *Engine) gapEvent(_ *stream, ev *Event) {
	e.emit(ev)
}

// crossOnFileFrame вызывается последним шагом Feed на каждый кадр файла
// (SV и не SV), когда все потоки уже обработали кадр: водяной знак файла —
// e.watermark(fs). Объединённые потоки (e.comb) водяной знак ведут по
// своему псевдофайлу.
func (e *Engine) crossOnFileFrame(_ *fileState, _ *capture.Frame) {}

// onFrame вызывается на каждый кадр потока после вывода частоты (последним
// из детекторов dispatch): накопление φ.
func (p *phaseStream) onFrame(_ *Engine, _ *stream, _ *frameTransition) {}

// phaseFinish вызывается в Finish после syncFinish: сравнение φ синхронных
// потоков.
func (e *Engine) phaseFinish() {}

// crossFinish вызывается в Finish после phaseFinish: выпуск задержанных
// разрывов.
func (e *Engine) crossFinish() {}

// fill заполняет метрики φ.
func (p *phaseStream) fill(_ *PhaseMetrics) {}

// fill заполняет метрики потерь захвата потока.
func (c *captureStream) fill(_ *CaptureMetrics) {}

// fill заполняет метрики потерь захвата файла.
func (c *crossFile) fill(_ *CaptureFileMetrics) {}
