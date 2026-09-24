package analysis

import "github.com/ban-devso/61850_sv_go/internal/capture"

// Группа «время»: CAPTURE_TIME_BACK (уровень файла), TIME_JITTER
// с агрегацией, гистограмма интервалов (p50/p99/min/max) [02, 3.4, 3.5].
// Классификатор разрывов — gap.go. Файл принадлежит группе «время».

// timingEngine — состояние группы на уровне движка.
type timingEngine struct{} //nolint:unused // заготовка группы

// timingFile — состояние группы на уровне файла.
type timingFile struct{}

// timingStream — состояние группы на уровне потока.
type timingStream struct{}

// TimingMetrics — метрики группы в StreamMetrics.Timing (интервалы, паузы).
type TimingMetrics struct{}

// TimingFileMetrics — метрики группы в FileInfo.Timing.
type TimingFileMetrics struct{}

// onFileFrame вызывается на каждый кадр файла (SV и не SV) первым шагом
// Feed, после учёта метки: back — метка меньше предыдущей метки файла
// (fs.prevTS — предыдущая, fs.lastTS — текущая). Событие — fs.event.
func (e *Engine) onFileFrame(_ *fileState, _ *capture.Frame, _ bool) {}

// onTransition вызывается на каждый переход кадров потока после
// gap.onTransition.
func (t *timingStream) onTransition(_ *Engine, _ *stream, _ *frameTransition) {}

// timingFinish вызывается в Finish после counterFinish.
func (e *Engine) timingFinish() {}

// fill заполняет метрики потока.
func (t *timingStream) fill(_ *TimingMetrics) {}

// fill заполняет метрики файла.
func (t *timingFile) fill(_ *TimingFileMetrics) {}
