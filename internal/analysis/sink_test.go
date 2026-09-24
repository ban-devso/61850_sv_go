package analysis

import (
	"testing"
)

// Приёмник событий [PLAN 2.5]: слияние одинаковых событий подряд,
// лимит MaxEvents, счётчики и порядок.

var (
	sinkKeyA = StreamKey{SvID: "AMU1", Src: [6]byte{0x9C, 0xD3, 0x32, 0, 0, 1}, APPID: 0x4000, VID: 2}
	sinkKeyB = StreamKey{SvID: "AMU2", Src: [6]byte{0x9C, 0xD3, 0x32, 0, 0, 2}, APPID: 0x4000, VID: 2}
	sinkSrcA = Source{File: 0, LAN: LANA}
)

// sinkEv строит событие потока key на кадрах from→to с метками в мкс.
func sinkEv(key StreamKey, code Code, from, to uint64) Event {
	return Event{
		Stream: key, Source: sinkSrcA, Code: code, Severity: code.DefaultSeverity(),
		StartFrame: from, EndFrame: to,
		StartTS: int64(from) * 1000, EndTS: int64(to) * 1000,
		Count: 1,
	}
}

// runSink подаёт события в приёмник и возвращает результат.
func runSink(t *testing.T, maxEvents int, evs ...Event) *Result {
	t.Helper()
	cfg := DefaultConfig()
	cfg.MaxEvents = maxEvents
	e := newTestEngine(cfg, defaultNames(1))
	for i := range evs {
		e.emit(&evs[i])
	}
	e.sinkFinish()
	res := &Result{}
	e.sink.fill(res)
	return res
}

func TestSinkMerge(t *testing.T) {
	dup := func(from, to uint64, cnt int64) Event {
		ev := sinkEv(sinkKeyA, CodeDuplicate, from, to)
		ev.Before, ev.After, ev.Dt = cnt, cnt, 27_000
		return ev
	}
	gap := func(from, to uint64) Event {
		ev := sinkEv(sinkKeyA, CodeSmpCntGap, from, to)
		ev.LostByCnt, ev.LostByTime, ev.Dt = 1, 1, 500_000
		return ev
	}
	sync := func(at uint64, fl EventFlags) Event {
		ev := sinkEv(sinkKeyA, CodeSyncChange, at, at)
		ev.Flags = fl
		return ev
	}
	other := func(ev Event, f func(*Event)) Event {
		f(&ev)
		return ev
	}
	timeBack := func(at uint64) Event {
		ev := sinkEv(StreamKey{}, CodeCaptureTimeBack, at, at)
		ev.Source, ev.Dt = Source{File: 0}, -4_000
		return ev
	}
	lanMissing := func(from, to uint64, present LAN) Event {
		ev := sinkEv(sinkKeyA, CodePRPLanMissing, from, to)
		ev.Source, ev.FrameLAN = Source{File: CombinedFile, LAN: LANAB}, present
		return ev
	}

	tests := []struct {
		name   string
		in     []Event
		counts []uint32 // Count сохранённых событий по порядку
	}{
		{
			name:   "одинаковые состояния подряд сливаются",
			in:     []Event{dup(1, 2, 10), dup(5, 6, 11), dup(9, 10, 12)},
			counts: []uint32{3},
		},
		{
			name:   "событие другого кода того же потока разрывает интервал",
			in:     []Event{dup(1, 2, 10), gap(3, 4), dup(5, 6, 11)},
			counts: []uint32{1, 1, 1},
		},
		{
			name: "событие другого потока не разрывает интервал",
			in: []Event{
				dup(1, 2, 10), sinkEv(sinkKeyB, CodeSmpCntGap, 3, 4), dup(5, 6, 11),
			},
			counts: []uint32{2, 1},
		},
		{
			name: "событие другого источника того же потока не разрывает интервал",
			in: []Event{
				dup(1, 2, 10),
				other(gap(3, 4), func(e *Event) { e.Source.LAN = LANB }),
				dup(5, 6, 11),
			},
			counts: []uint32{2, 1},
		},
		{
			name:   "разрывы встык сливаются",
			in:     []Event{gap(1, 2), gap(2, 3), gap(3, 4)},
			counts: []uint32{3},
		},
		{
			name:   "разрывы не встык — отдельные события",
			in:     []Event{gap(1, 2), gap(5, 6)},
			counts: []uint32{1, 1},
		},
		{
			name:   "SYNC_CHANGE разного направления — разные",
			in:     []Event{sync(1, FlagSyncLost), sync(2, FlagSyncRestored), sync(3, FlagSyncLost)},
			counts: []uint32{1, 1, 1},
		},
		{
			name: "разная серьёзность — разные события",
			in: []Event{
				other(sinkEv(sinkKeyA, CodeSmpCnt0Phase, 1, 1), func(e *Event) { e.Severity = Warning }),
				other(sinkEv(sinkKeyA, CodeSmpCnt0Phase, 1, 1), func(e *Event) { e.Severity = Error }),
			},
			counts: []uint32{1, 1},
		},
		{
			name: "разные флаги — разные события",
			in: []Event{
				other(sinkEv(sinkKeyA, CodeCaptureLoss, 1, 2), func(e *Event) { e.Flags = FlagStartArtifact }),
				sinkEv(sinkKeyA, CodeCaptureLoss, 2, 3),
			},
			counts: []uint32{1, 1},
		},
		{
			name: "Count входящих событий суммируется",
			in: []Event{
				other(dup(1, 5, 10), func(e *Event) { e.Count = 4 }),
				other(dup(6, 9, 11), func(e *Event) { e.Count = 3 }),
			},
			counts: []uint32{7},
		},
		{
			name: "окна TIME_JITTER агрегирует детектор — не сливаются",
			in: []Event{
				other(sinkEv(sinkKeyA, CodeTimeJitter, 1, 5), func(e *Event) { e.Count = 4 }),
				other(sinkEv(sinkKeyA, CodeTimeJitter, 6, 9), func(e *Event) { e.Count = 3 }),
			},
			counts: []uint32{4, 3},
		},
		{
			name:   "CAPTURE_TIME_BACK на соседних кадрах сливается",
			in:     []Event{timeBack(7), timeBack(8), timeBack(20)},
			counts: []uint32{2, 1},
		},
		{
			name: "PRP_LAN_MISSING разного направления — разные",
			in: []Event{
				lanMissing(1, 2, LANA), lanMissing(5, 6, LANB), lanMissing(9, 10, LANA),
			},
			counts: []uint32{2, 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runSink(t, 100, tt.in...)
			got := make([]uint32, len(res.Events))
			for i := range res.Events {
				got[i] = res.Events[i].Count
			}
			if len(got) != len(tt.counts) {
				t.Fatalf("Count событий %v, ожидается %v", got, tt.counts)
			}
			for i := range got {
				if got[i] != tt.counts[i] {
					t.Fatalf("Count событий %v, ожидается %v", got, tt.counts)
				}
			}
			var total uint64
			for _, c := range res.Counts {
				total += c
			}
			var want uint64
			for i := range tt.in {
				want += uint64(tt.in[i].Count)
			}
			if total != want || res.Overflow {
				t.Errorf("сумма Counts %d, ожидается %d; переполнение %v", total, want, res.Overflow)
			}
		})
	}
}

// TestSinkMergeFields: у интервала Start* — первое, End* — последнее,
// Before — у первого, After — у последнего, потери и разрывы SeqNr
// суммируются, Dt — наибольший.
func TestSinkMergeFields(t *testing.T) {
	a := sinkEv(sinkKeyA, CodeSmpCntGap, 10, 11)
	a.Before, a.After, a.Dt, a.LostByCnt, a.LostByTime, a.SeqGap = 100, 102, 500, 1, 1, 1
	b := sinkEv(sinkKeyA, CodeSmpCntGap, 11, 12)
	b.Before, b.After, b.Dt, b.LostByCnt, b.LostByTime, b.SeqGap = 102, 105, 750, 2, 2, 2

	res := runSink(t, 10, a, b)
	if len(res.Events) != 1 {
		t.Fatalf("событий %d, ожидается 1", len(res.Events))
	}
	got := res.Events[0]
	want := a
	want.EndFrame, want.EndTS, want.After = 12, 12_000, 105
	want.Count, want.Dt, want.LostByCnt, want.LostByTime, want.SeqGap = 2, 750, 3, 3, 3
	want.FrameFile, want.FrameLAN = sinkSrcA.File, sinkSrcA.LAN // у обычного потока — Source
	if got != want {
		t.Errorf("интервал\n%+v\nожидается\n%+v", got, want)
	}
}

func TestSinkOverflow(t *testing.T) {
	jit := func(from uint64, cnt uint32) Event {
		ev := sinkEv(sinkKeyA, CodeDuplicate, from, from+1)
		ev.Count = cnt
		return ev
	}
	lost := sinkEv(sinkKeyA, CodeStreamLost, 20, 21)
	lostB := sinkEv(sinkKeyB, CodeStreamLost, 22, 23)

	// Лимит 2: DUPLICATE, LOST, затем LOST другого потока не помещается,
	// а DUPLICATE после LOST — новый интервал и тоже не помещается.
	res := runSink(t, 2, jit(1, 2), lost, lostB, jit(30, 5))
	if len(res.Events) != 2 || !res.Overflow {
		t.Fatalf("событий %d, переполнение %v; ожидается 2 и true", len(res.Events), res.Overflow)
	}
	if res.Counts[CodeDuplicate] != 7 || res.Counts[CodeStreamLost] != 2 {
		t.Errorf("Counts DUPLICATE %d, LOST %d; ожидается 7 и 2",
			res.Counts[CodeDuplicate], res.Counts[CodeStreamLost])
	}

	// Слияние с уже сохранённым событием при заполненном лимите работает.
	res = runSink(t, 1, jit(1, 2), jit(5, 3))
	if len(res.Events) != 1 || res.Overflow || res.Events[0].Count != 5 {
		t.Errorf("лимит 1, слияние: событий %d, переполнение %v", len(res.Events), res.Overflow)
	}

	// Лимит 0 — события не хранятся, счётчики ведутся.
	res = runSink(t, 0, jit(1, 2))
	if len(res.Events) != 0 || !res.Overflow || res.Counts[CodeDuplicate] != 2 {
		t.Errorf("лимит 0: событий %d, переполнение %v, Counts %d",
			len(res.Events), res.Overflow, res.Counts[CodeDuplicate])
	}
}

// TestSinkOrder: результат упорядочен по StartTS, затем по потоку,
// источнику и коду — независимо от порядка выпуска (задержанные разрывы,
// события прогрева).
func TestSinkOrder(t *testing.T) {
	late := sinkEv(sinkKeyA, CodeStreamLost, 5, 6) // выпущен позже
	fileEv := sinkEv(StreamKey{}, CodeCaptureTimeBack, 7, 7)
	fileEv.Source = Source{File: 0}
	in := []Event{
		sinkEv(sinkKeyB, CodeDuplicate, 7, 7),
		sinkEv(sinkKeyA, CodeTimeJitter, 7, 8),
		fileEv,
		sinkEv(sinkKeyA, CodeDuplicate, 7, 7),
		sinkEv(sinkKeyA, CodeSmpCntRange, 9, 9),
		late,
	}
	res := runSink(t, 100, in...)
	type key struct {
		svid string
		code Code
	}
	want := []key{
		{"AMU1", CodeStreamLost},
		{"", CodeCaptureTimeBack},
		{"AMU1", CodeDuplicate},
		{"AMU1", CodeTimeJitter},
		{"AMU2", CodeDuplicate},
		{"AMU1", CodeSmpCntRange},
	}
	if len(res.Events) != len(want) {
		t.Fatalf("событий %d, ожидается %d", len(res.Events), len(want))
	}
	for i, w := range want {
		ev := &res.Events[i]
		if ev.Stream.SvID != w.svid || ev.Code != w.code {
			t.Errorf("событие %d: %s %s, ожидается %s %s", i, ev.Stream.SvID, ev.Code, w.svid, w.code)
		}
	}
}

// BenchmarkSinkEmit — приём событий: слияние с последним интервалом потока
// (merge) и новый интервал на каждое событие (new, 10 потоков по очереди,
// коды чередуются; сверх MaxEvents — путь переполнения).
func BenchmarkSinkEmit(b *testing.B) {
	b.Run("merge", func(b *testing.B) {
		e := newTestEngine(DefaultConfig(), defaultNames(1))
		b.ReportAllocs()
		for i := range b.N {
			ev := sinkEv(sinkKeyA, CodeDuplicate, uint64(i), uint64(i)) //nolint:gosec // i ≥ 0
			e.emit(&ev)
		}
	})
	b.Run("new", func(b *testing.B) {
		keys := make([]StreamKey, 10)
		for i := range keys {
			keys[i] = sinkKeyA
			keys[i].Src[5] = byte(i)
		}
		e := newTestEngine(DefaultConfig(), defaultNames(1))
		b.ReportAllocs()
		for i := range b.N {
			ev := sinkEv(keys[i%len(keys)], Code(1+i%3), uint64(i), uint64(i)) //nolint:gosec // i ≥ 0
			e.emit(&ev)
		}
		e.sinkFinish()
	})
}

// TestSinkNoAllocs: слияние с существующим интервалом не аллоцирует.
func TestSinkNoAllocs(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	ev := sinkEv(sinkKeyA, CodeDuplicate, 1, 1)
	e.emit(&ev)
	n := uint64(1)
	allocs := testing.AllocsPerRun(1000, func() {
		n++
		ev := sinkEv(sinkKeyA, CodeDuplicate, n, n)
		e.emit(&ev)
	})
	if allocs != 0 {
		t.Errorf("аллокаций на слияние: %v", allocs)
	}
}
