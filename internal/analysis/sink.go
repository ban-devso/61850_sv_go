package analysis

// Группа «агрегация/метрики/CLI»: приёмник событий [PLAN 2.5]. Заготовка
// сохраняет события до Config.MaxEvents, ведёт счётчики по кодам с учётом
// Count и флаг переполнения. Слияние одинаковых событий подряд в интервал
// — задача группы. Файл принадлежит группе.

// sink — приёмник событий.
type sink struct {
	max      int
	events   []Event
	counts   [NumCodes]uint64
	overflow bool
}

// init настраивает приёмник по конфигурации.
func (k *sink) init(cfg *Config) {
	k.max = cfg.MaxEvents
}

// emit принимает событие; ev после возврата не используется. Детекторы
// вызывают его для всех событий, кроме разрывов (те идут через gapEvent).
func (e *Engine) emit(ev *Event) {
	k := &e.sink
	if ev.Code < numCodes {
		k.counts[ev.Code] += uint64(max(ev.Count, 1))
	}
	if len(k.events) >= k.max {
		k.overflow = true
		return
	}
	k.events = append(k.events, *ev)
}

// sinkFinish вызывается в Finish последним перед сборкой метрик.
func (e *Engine) sinkFinish() {}

// fill переносит события и счётчики в результат.
func (k *sink) fill(res *Result) {
	res.Events = k.events
	res.Counts = k.counts
	res.Overflow = k.overflow
}
