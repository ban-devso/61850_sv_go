package analysis

// Группа «синхронизация и PRP», часть синхронизации: SYNC_CHANGE [02, 3.4].
// Файл принадлежит группе.

// syncEngine — состояние группы на уровне движка.
type syncEngine struct{} //nolint:unused // заготовка группы

// syncStream — состояние группы на уровне потока.
type syncStream struct{}

// SyncMetrics — метрики группы в StreamMetrics.Sync (smpSynch первый/
// последний, время по состояниям).
type SyncMetrics struct{}

// onFrame вызывается на каждый кадр потока после группы «время»; tr.Prev
// может быть nil (первый кадр).
func (y *syncStream) onFrame(_ *Engine, _ *stream, _ *frameTransition) {}

// syncFinish вызывается в Finish после timingFinish.
func (e *Engine) syncFinish() {}

// fill заполняет метрики группы.
func (y *syncStream) fill(_ *SyncMetrics) {}
