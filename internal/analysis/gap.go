package analysis

// Группа «время», классификатор разрыва кадров prev→cur. Один разрыв — одно
// событие по приоритету [PLAN, уточнения п. 1]: PUBLISHER_PAUSE >
// WHOLE_SECOND_SKIP > STREAM_LOST > SMPCNT_GAP. События разрывов отдаются
// не в e.emit, а в e.gapEvent (cross.go): группа «межпотоковые» задерживает
// их и переклассифицирует в CAPTURE_LOSS. Файл принадлежит группе «время».

// gapStream — состояние классификатора на уровне потока.
type gapStream struct{}

// onTransition вызывается на каждый переход кадров потока с предыдущим
// кадром (tr.Prev ≠ nil) после группы «счётчик». В tr: Dt, FrameDt, NoASDU,
// CntStep (Δ smpCnt по модулю частоты от последнего ASDU prev к первому
// ASDU cur), SeqGap/HasSeq (разрыв PRP SeqNr), кадры и метки обоих кадров.
// Событие перехода строит tr.event(s, code).
func (g *gapStream) onTransition(_ *Engine, _ *stream, _ *frameTransition) {}

// fill заполняет метрики пауз в StreamMetrics.Timing.
func (g *gapStream) fill(_ *TimingMetrics) {}
