package analysis

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
)

// Группа «агрегация/метрики/CLI»: приёмник событий [PLAN 2.5],
// [02, 3.4 последний абзац]. Файл принадлежит группе.
//
// Слияние в интервал. Событие ev сливается с последним сохранённым
// событием k того же потока и источника (Stream, Source), если:
//
//   - между ними приёмник не получал других событий этого потока и
//     источника (порядок — порядок вызовов emit: у задержанных разрывов
//     и событий прогрева это момент выпуска, а не метка кадра);
//   - совпадают Code, Severity и Flags (SYNC_CHANGE разного направления,
//     CAPTURE_LOSS с пометкой «артефакт старта» и без неё, SMPCNT0_PHASE
//     W и E — разные события);
//   - для кодов-инцидентов (разрывы, SMPCNT_BACK, SYNC_CHANGE,
//     SMPCNT0_PHASE — см. mergeAdjacent) ev начинается не позже конца k:
//     разрывы встык (кадр конца одного — кадр начала следующего), без
//     нормального перехода между ними. Разрывы, разделённые нормальными
//     кадрами, — отдельные события: у каждой паузы своя длительность и
//     время, в отчёте они нужны по отдельности. Коды-состояния (ошибки
//     формата, SMPCNT_RANGE, DUPLICATE, CAPTURE_TIME_BACK, TIME_JITTER,
//     PRP_*) сливаются без этого условия: повторяющийся сбой даёт одну
//     строку со счётчиком.
//
// У интервала Count — сумма Count, Start* и Before — у события с меньшей
// меткой начала, End* и After — у события с большей меткой конца;
// LostByCnt, LostByTime, Seconds и SeqGap суммируются; Dt — наибольший
// по модулю.
//
// Лимит. Сверх Config.MaxEvents новые интервалы не сохраняются (слияние
// с уже сохранёнными продолжается), но учитываются в Counts по коду
// с учётом Count; выставляется Overflow.
//
// Порядок. sinkFinish сортирует события по StartTS, затем по потоку
// (svID, src MAC, dst MAC, APPID, VLAN), источнику, коду и кадру начала:
// результат не зависит от того, когда группа выпустила событие.
//
// Память: события плюс запись на пару (поток, источник), у которой были
// события; на кадр без событий приёмник не вызывается.

// sinkKey — поток и источник события.
type sinkKey struct {
	stream StreamKey
	src    Source
}

// sink — приёмник событий.
type sink struct {
	max    int
	events []Event
	// last — индекс в events последнего события пары (поток, источник)
	// или −1, если последнее событие пары не сохранено (лимит).
	last     map[sinkKey]int
	counts   [NumCodes]uint64
	overflow bool
}

// init настраивает приёмник по конфигурации.
func (k *sink) init(cfg *Config) {
	k.max = cfg.MaxEvents
	k.last = make(map[sinkKey]int)
}

// emit принимает событие; ev после возврата не используется. Детекторы
// вызывают его для всех событий, кроме разрывов (те идут через gapEvent).
func (e *Engine) emit(ev *Event) {
	e.sink.add(ev)
}

// add учитывает событие: сливает с предыдущим или сохраняет новое.
func (k *sink) add(ev *Event) {
	if ev.Count == 0 {
		ev.Count = 1
	}
	if ev.Code < numCodes {
		k.counts[ev.Code] += uint64(ev.Count)
	}
	key := sinkKey{stream: ev.Stream, src: ev.Source}
	i, seen := k.last[key]
	if seen && i >= 0 && mergeable(&k.events[i], ev) {
		merge(&k.events[i], ev)
		return
	}
	if len(k.events) >= k.max {
		k.overflow = true
		k.last[key] = -1
		return
	}
	k.last[key] = len(k.events)
	k.events = append(k.events, *ev)
}

// mergeable сообщает, продолжает ли ev интервал k (поток и источник
// уже совпадают).
func mergeable(k, ev *Event) bool {
	if k.Code != ev.Code || k.Severity != ev.Severity || k.Flags != ev.Flags {
		return false
	}
	return !mergeAdjacent(ev.Code) || ev.StartTS <= k.EndTS
}

// mergeAdjacent сообщает, что код — инцидент: события сливаются, только
// если идут встык (см. комментарий к файлу).
func mergeAdjacent(c Code) bool {
	switch c {
	case CodeSmpCntGap, CodeSmpCntBack, CodeStreamLost, CodeWholeSecondSkip,
		CodePublisherPause, CodeCaptureLoss, CodeSyncChange, CodeSmpCnt0Phase:
		return true
	default:
		return false
	}
}

// merge дописывает ev в интервал k.
func merge(k, ev *Event) {
	if ev.StartTS < k.StartTS {
		k.StartTS, k.StartFrame, k.Before = ev.StartTS, ev.StartFrame, ev.Before
	}
	if ev.EndTS >= k.EndTS {
		k.EndTS, k.EndFrame, k.After = ev.EndTS, ev.EndFrame, ev.After
	}
	k.Count += ev.Count
	k.LostByCnt += ev.LostByCnt
	k.LostByTime += ev.LostByTime
	k.Seconds += ev.Seconds
	k.SeqGap += ev.SeqGap
	if absInt64(ev.Dt) > absInt64(k.Dt) {
		k.Dt = ev.Dt
	}
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// sinkFinish вызывается в Finish последним перед сборкой метрик:
// упорядочивает события.
func (e *Engine) sinkFinish() {
	slices.SortStableFunc(e.sink.events, compareEvents)
	e.sink.last = nil
}

// compareEvents — порядок событий в результате.
func compareEvents(a, b Event) int {
	if c := cmp.Compare(a.StartTS, b.StartTS); c != 0 {
		return c
	}
	if c := compareKeys(&a.Stream, &b.Stream); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Source.File, b.Source.File); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Source.LAN, b.Source.LAN); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Code, b.Code); c != 0 {
		return c
	}
	if c := cmp.Compare(a.StartFrame, b.StartFrame); c != 0 {
		return c
	}
	return cmp.Compare(a.EndTS, b.EndTS)
}

// compareKeys сравнивает ключи потоков: svID, src MAC, dst MAC, APPID,
// VLAN ID.
func compareKeys(a, b *StreamKey) int {
	if c := strings.Compare(a.SvID, b.SvID); c != 0 {
		return c
	}
	if c := bytes.Compare(a.Src[:], b.Src[:]); c != 0 {
		return c
	}
	if c := bytes.Compare(a.Dst[:], b.Dst[:]); c != 0 {
		return c
	}
	if c := cmp.Compare(a.APPID, b.APPID); c != 0 {
		return c
	}
	return cmp.Compare(a.VID, b.VID)
}

// fill переносит события и счётчики в результат.
func (k *sink) fill(res *Result) {
	res.Events = k.events
	res.Counts = k.counts
	res.Overflow = k.overflow
}
