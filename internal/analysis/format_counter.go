package analysis

import (
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Группа «счётчик/формат» [02, 3.4]: SV_LENGTH_BAD, ASDU_FIELD_SIZE,
// NOASDU_MISMATCH (из decode и смена noASDU в потоке), SMPCNT_RANGE,
// SMPCNT_BACK (с перезапуском MU), DUPLICATE. Файл принадлежит группе;
// ядро только вызывает хуки ниже (порядок — Engine).

// counterEngine — состояние группы на уровне движка.
type counterEngine struct{} //nolint:unused // заготовка группы

// counterFile — состояние группы на уровне файла.
type counterFile struct{} //nolint:unused // заготовка группы

// counterStream — состояние группы на уровне потока.
type counterStream struct{}

// CounterMetrics — метрики группы в StreamMetrics.Counter.
type CounterMetrics struct{}

// onFormatProblem вызывается для кадра SV с df.Problems ≠ 0 до разбиения
// на потоки (шаг 2 Feed). Невалидные ASDU в потоки не попадают; поток для
// события можно найти через e.streamOf(fs, Source{fs.idx, lanOf(df)}, df,
// svID), событие уровня файла — fs.event.
func (e *Engine) onFormatProblem(_ *fileState, _ *capture.Frame, _ *decode.Frame) {}

// onFrame вызывается на каждый кадр потока после вывода частоты, перед
// onASDU (смена noASDU: tr.Cur.NoASDU против предыдущего кадра).
func (c *counterStream) onFrame(_ *Engine, _ *stream, _ *frameTransition) {}

// onASDU вызывается на каждый валидный ASDU потока в порядке потока:
// prev — предыдущий ASDU (внутри кадра или последний ASDU прошлого кадра),
// nil у первого ASDU потока. Частота — s.rate.
func (c *counterStream) onASDU(_ *Engine, _ *stream, _ *frameObs, _, _ *asduObs) {}

// counterFinish вызывается в Finish после завершения прогрева всех потоков.
func (e *Engine) counterFinish() {}

// fill заполняет метрики группы.
func (c *counterStream) fill(_ *CounterMetrics) {}
