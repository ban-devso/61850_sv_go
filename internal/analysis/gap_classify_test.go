package analysis

import (
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Классификатор разрыва кадров (группа «время»): один разрыв — одно
// событие по приоритету PUBLISHER_PAUSE > WHOLE_SECOND_SKIP > STREAM_LOST >
// SMPCNT_GAP [PLAN, уточнения п. 1], [02, 3.4].

// timeCodes — коды группы «время». Тесты группы проверяют только их:
// те же дефекты дают и события других групп (например, PRP_SEQ_GAP при
// потере в LAN), которые проверяют сами группы.
var timeCodes = []Code{
	CodeSmpCntGap, CodeStreamLost, CodeWholeSecondSkip, CodePublisherPause,
	CodeCaptureTimeBack, CodeTimeJitter,
}

// wantTimeCodes — wantCodes по кодам группы «время».
func wantTimeCodes(t testing.TB, res *Result, codes ...Code) {
	t.Helper()
	var got []Code
	for _, c := range timeCodes {
		if res.Counts[c] > 0 {
			got = append(got, c)
		}
	}
	want := slices.Clone(codes)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("коды группы «время» %v, ожидаются %v", got, want)
		for i := range res.Events[:min(len(res.Events), 10)] {
			ev := &res.Events[i]
			t.Logf("  %s %s src=%v кадры %d–%d dt=%d count=%d", ev.Code, ev.Stream.SvID, ev.Source,
				ev.StartFrame, ev.EndFrame, ev.Dt, ev.Count)
		}
	}
}

// gapWant — ожидаемое событие разрыва.
type gapWant struct {
	code       Code
	lostByCnt  int64
	lostByTime int64
	seconds    int32
	seqGap     int32
	before     int64
	after      int64
}

// gapEvents возвращает события разрывов результата.
func gapEvents(res *Result) []Event {
	var out []Event
	for _, ev := range res.Events {
		switch ev.Code {
		case CodeSmpCntGap, CodeStreamLost, CodeWholeSecondSkip, CodePublisherPause:
			out = append(out, ev)
		default:
		}
	}
	return out
}

// lreStream — поток AMU1 выхода LRE (без RCT), как в prp0.
func lreStream(frames int) svtest.StreamConfig {
	return leStream("AMU1", macA, frames)
}

func TestGapClassify(t *testing.T) {
	loss := func(at, n int) svtest.Defect { return svtest.Defect{Kind: svtest.DefectLoss, At: at, N: n} }
	pause := func(at int, d time.Duration) svtest.Defect {
		return svtest.Defect{Kind: svtest.DefectPause, At: at, Dur: d}
	}
	// Поток 4000/1 с smpCnt с 0: кадр i несёт smpCnt i mod 4000.
	tests := []struct {
		name string
		cfg  svtest.StreamConfig
		defs []svtest.Defect
		want []gapWant
	}{
		{
			name: "потеря 1 кадра в eth0 — SMPCNT_GAP",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{loss(5000, 1)},
			want: []gapWant{{CodeSmpCntGap, 1, 1, 0, 1, 999, 1001}},
		},
		{
			name: "потеря 3 кадров в eth0 — SMPCNT_GAP (dt 1 мс ≤ 5·Δt)",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{loss(5000, 3)},
			want: []gapWant{{CodeSmpCntGap, 3, 3, 0, 3, 999, 1003}},
		},
		{
			name: "потеря 10 кадров в eth0 — STREAM_LOST (SeqNr разорван на 10)",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{loss(5000, 10)},
			want: []gapWant{{CodeStreamLost, 10, 10, 0, 10, 999, 1010}},
		},
		{
			name: "потеря 10 кадров без RCT — STREAM_LOST",
			cfg:  lreStream(12000),
			defs: []svtest.Defect{loss(5000, 10)},
			want: []gapWant{{CodeStreamLost, 10, 10, 0, 0, 999, 1010}},
		},
		{
			name: "пауза 1 с на границе секунды в eth0 — PUBLISHER_PAUSE",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{pause(8000, time.Second)},
			want: []gapWant{{CodePublisherPause, 0, 4000, 1, 0, 3999, 0}},
		},
		{
			name: "пауза 1 с внутри секунды в eth0 — PUBLISHER_PAUSE",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{pause(6000, time.Second)},
			want: []gapWant{{CodePublisherPause, 0, 4000, 1, 0, 1999, 2000}},
		},
		{
			name: "пауза 1 с без RCT — WHOLE_SECOND_SKIP",
			cfg:  lreStream(12000),
			defs: []svtest.Defect{pause(8000, time.Second)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 4000, 1, 0, 3999, 0}},
		},
		{
			name: "пауза 1 с внутри секунды без RCT — WHOLE_SECOND_SKIP",
			cfg:  lreStream(12000),
			defs: []svtest.Defect{pause(6000, time.Second)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 4000, 1, 0, 1999, 2000}},
		},
		{
			name: "пауза 2 с без RCT — WHOLE_SECOND_SKIP, N = 2",
			cfg:  lreStream(12000),
			defs: []svtest.Defect{pause(6000, 2*time.Second)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 8000, 2, 0, 1999, 2000}},
		},
		{
			name: "пауза 2 с в eth0 — PUBLISHER_PAUSE, N = 2",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{pause(6000, 2*time.Second)},
			want: []gapWant{{CodePublisherPause, 0, 8000, 2, 0, 1999, 2000}},
		},
		{
			name: "пауза 0,4 с без RCT — STREAM_LOST (не целые секунды)",
			cfg:  lreStream(12000),
			defs: []svtest.Defect{pause(6000, 400*time.Millisecond)},
			want: []gapWant{{CodeStreamLost, 1600, 1600, 0, 0, 1999, 3600}},
		},
		{
			name: "пауза 0,4 с в eth0 — PUBLISHER_PAUSE",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{pause(6000, 400*time.Millisecond)},
			want: []gapWant{{CodePublisherPause, 1600, 1600, 0, 0, 1999, 3600}},
		},
		{
			name: "пауза 1 с со скачком smpCnt на 100 без RCT — STREAM_LOST",
			cfg:  lreStream(12000),
			defs: []svtest.Defect{
				pause(6000, time.Second),
				{Kind: svtest.DefectSmpCntBack, At: 6000, N: -100},
			},
			want: []gapWant{{CodeStreamLost, 100, 4000, 1, 0, 1999, 2100}},
		},
		{
			// По приоритету WHOLE_SECOND_SKIP > STREAM_LOST: потеря ровно
			// секунды кадров в сети неотличима по времени и счётчику от
			// паузы, причину показывает SeqGap.
			name: "потеря 1 с кадров в eth0 — WHOLE_SECOND_SKIP с SeqGap",
			cfg:  ethStream("AMU1", macA, 12000),
			defs: []svtest.Defect{loss(6000, 4000)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 4000, 1, 4000, 1999, 2000}},
		},
		{
			name: "4800/2: потеря 1 кадра — SMPCNT_GAP",
			cfg:  rateStream(4800, 2, 0, 12000),
			defs: []svtest.Defect{loss(5000, 1)},
			want: []gapWant{{CodeSmpCntGap, 2, 2, 0, 0, 399, 402}},
		},
		{
			name: "4800/2: потеря 3 кадров — STREAM_LOST (k = 3)",
			cfg:  rateStream(4800, 2, 0, 12000),
			defs: []svtest.Defect{loss(5000, 3)},
			want: []gapWant{{CodeStreamLost, 6, 6, 0, 0, 399, 406}},
		},
		{
			name: "4800/2: пауза 1 с — WHOLE_SECOND_SKIP",
			cfg:  rateStream(4800, 2, 0, 12000),
			defs: []svtest.Defect{pause(6000, time.Second)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 4800, 1, 0, 2399, 2400}},
		},
		{
			name: "14400/6: потеря 1 кадра — SMPCNT_GAP",
			cfg:  rateStream(14400, 6, 0, 12000),
			defs: []svtest.Defect{loss(5000, 1)},
			want: []gapWant{{CodeSmpCntGap, 6, 6, 0, 0, 1199, 1206}},
		},
		{
			name: "14400/6: пауза 1 с — WHOLE_SECOND_SKIP",
			cfg:  rateStream(14400, 6, 0, 12000),
			defs: []svtest.Defect{pause(6000, time.Second)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 14400, 1, 0, 7199, 7200}},
		},
		{
			name: "12800/8: потеря 1 кадра — SMPCNT_GAP",
			cfg:  rateStream(12800, 8, 0, 8000),
			defs: []svtest.Defect{loss(5000, 1)},
			want: []gapWant{{CodeSmpCntGap, 8, 8, 0, 0, 1599, 1608}},
		},
		{
			name: "12800/8: потеря 3 кадров — STREAM_LOST",
			cfg:  rateStream(12800, 8, 0, 8000),
			defs: []svtest.Defect{loss(5000, 3)},
			want: []gapWant{{CodeStreamLost, 24, 24, 0, 0, 1599, 1624}},
		},
		{
			name: "12800/8: пауза 2 с — WHOLE_SECOND_SKIP",
			cfg:  rateStream(12800, 8, 0, 8000),
			defs: []svtest.Defect{pause(5000, 2*time.Second)},
			want: []gapWant{{CodeWholeSecondSkip, 0, 25600, 2, 0, 1599, 1600}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(tt.cfg, tt.defs...))
			codes := make([]Code, 0, len(tt.want))
			for _, w := range tt.want {
				codes = append(codes, w.code)
			}
			wantTimeCodes(t, res, codes...)
			evs := gapEvents(res)
			if len(evs) != len(tt.want) {
				t.Fatalf("событий разрыва %d, ожидается %d", len(evs), len(tt.want))
			}
			for i, w := range tt.want {
				ev := &evs[i]
				got := gapWant{ev.Code, ev.LostByCnt, ev.LostByTime, ev.Seconds, ev.SeqGap, ev.Before, ev.After}
				if got != w {
					t.Errorf("событие %+v, ожидается %+v", got, w)
				}
				if ev.Count != 1 || ev.Dt <= 0 || ev.EndFrame <= ev.StartFrame {
					t.Errorf("событие: count %d, dt %d, кадры %d–%d", ev.Count, ev.Dt, ev.StartFrame, ev.EndFrame)
				}
			}
		})
	}
}

// TestGapPRPFiles: пауза 1 с одного захвата в eth0/eth1 — PUBLISHER_PAUSE,
// в prp0 — WHOLE_SECOND_SKIP; потеря в одной LAN — разрыв только в ней
// [PLAN, уточнения п. 1].
func TestGapPRPFiles(t *testing.T) {
	c := svtest.StreamLE("AMU1", 12000)
	c.VLANs = []svtest.VLAN{{Priority: 6, VID: 2}}

	// Объединённый поток A+B — вид LRE, как prp0: он даёт свой разрыв.
	// Кадры по обе стороны паузы из одной LAN (первые копии — из A) дают
	// SeqNr и PUBLISHER_PAUSE, из разных LAN — SeqNr нет, остаётся
	// WHOLE_SECOND_SKIP.
	pauseDef := svtest.Defect{Kind: svtest.DefectPause, At: 6000, Dur: time.Second}
	t.Run("пауза 1 с", func(t *testing.T) {
		eth0, eth1, prp0 := svtest.SplitPRP(svtest.Generate(c, pauseDef))
		res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1", "prp0"}, eth0, eth1, prp0)
		want := map[Source]Code{
			{0, LANA}:             CodePublisherPause,
			{1, LANB}:             CodePublisherPause,
			{2, LANNone}:          CodeWholeSecondSkip,
			{CombinedFile, LANAB}: CodePublisherPause,
		}
		evs := gapEvents(res)
		if len(evs) != len(want) {
			t.Fatalf("событий разрыва %d, ожидается %d: %+v", len(evs), len(want), evs)
		}
		for _, ev := range evs {
			if want[ev.Source] != ev.Code || ev.Seconds != 1 {
				t.Errorf("%+v: %s N=%d, ожидается %s N=1", ev.Source, ev.Code, ev.Seconds, want[ev.Source])
			}
		}
	})
	t.Run("пауза 1 с, первый кадр после неё только в LAN B", func(t *testing.T) {
		eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(c, pauseDef, lossIn(svtest.LanA, 6000, 1)))
		res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1"}, eth0, eth1)
		want := map[Source]Code{
			{0, LANA}:             CodePublisherPause,
			{1, LANB}:             CodePublisherPause,
			{CombinedFile, LANAB}: CodeWholeSecondSkip,
		}
		evs := gapEvents(res)
		if len(evs) != len(want) {
			t.Fatalf("событий разрыва %d, ожидается %d: %+v", len(evs), len(want), evs)
		}
		for _, ev := range evs {
			if want[ev.Source] != ev.Code || ev.Seconds != 1 {
				t.Errorf("%+v: %s N=%d, ожидается %s N=1", ev.Source, ev.Code, ev.Seconds, want[ev.Source])
			}
			// Кадр начала объединённого — последний кадр LAN A до паузы
			// (номер 6000 в eth0).
			if ev.Source.File == CombinedFile && (ev.FrameFile != 0 || ev.FrameLAN != LANA || ev.StartFrame != 6000) {
				t.Errorf("объединённый: кадр %d файла %d LAN %d, ожидается 6000 файла 0 LAN A",
					ev.StartFrame, ev.FrameFile, ev.FrameLAN)
			}
		}
	})
	t.Run("потеря 10 кадров в LAN A", func(t *testing.T) {
		eth0, eth1, prp0 := svtest.SplitPRP(svtest.Generate(c,
			svtest.Defect{Kind: svtest.DefectLoss, At: 6000, N: 10, Lan: svtest.LanA}))
		res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1", "prp0"}, eth0, eth1, prp0)
		evs := gapEvents(res)
		if len(evs) != 1 || evs[0].Source != (Source{0, LANA}) || evs[0].Code != CodeStreamLost ||
			evs[0].SeqGap != 10 {
			t.Fatalf("события разрыва %+v, ожидается один STREAM_LOST в eth0 с SeqGap 10", evs)
		}
	})
	t.Run("потеря 10 кадров в LAN A в одном файле A+B", func(t *testing.T) {
		pkts := svtest.Generate(c, svtest.Defect{Kind: svtest.DefectLoss, At: 6000, N: 10, Lan: svtest.LanA})
		res := run(t, DefaultConfig(), pkts)
		evs := gapEvents(res)
		if len(evs) != 1 || evs[0].Source != (Source{0, LANA}) || evs[0].Code != CodeStreamLost {
			t.Fatalf("события разрыва %+v, ожидается один STREAM_LOST в LAN A", evs)
		}
	})
}

// TestGapPhaseShift: сдвиг задержки MU (DefectPhaseShift) меняет один dt.
// Малый сдвиг — ничего или TIME_JITTER; сдвиг больше k·Δt − Δt — пауза по
// времени без потерь по счётчику: в eth0 PUBLISHER_PAUSE (SeqNr
// непрерывен), без RCT — задержка кадра, TIME_JITTER [PLAN, уточнения п. 7].
func TestGapPhaseShift(t *testing.T) {
	shift := func(d time.Duration) svtest.Defect {
		return svtest.Defect{Kind: svtest.DefectPhaseShift, At: 6000, Dur: d}
	}
	tests := []struct {
		name string
		cfg  svtest.StreamConfig
		d    time.Duration
		want []Code
	}{
		{"−200 мкс: dt 50 мкс, ниже порога", lreStream(12000), -200 * time.Microsecond, nil},
		{"+250 мкс: dt 500 мкс, ниже порога", lreStream(12000), 250 * time.Microsecond, nil},
		{
			"+800 мкс: dt 1,05 мс — TIME_JITTER", lreStream(12000), 800 * time.Microsecond,
			[]Code{CodeTimeJitter},
		},
		{
			"+2 мс без RCT — TIME_JITTER", lreStream(12000), 2 * time.Millisecond,
			[]Code{CodeTimeJitter},
		},
		{
			"+2 мс в eth0 — PUBLISHER_PAUSE", ethStream("AMU1", macA, 12000), 2 * time.Millisecond,
			[]Code{CodePublisherPause},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(tt.cfg, shift(tt.d)))
			wantTimeCodes(t, res, tt.want...)
			for _, ev := range gapEvents(res) {
				if ev.LostByCnt != 0 || ev.LostByTime != 8 {
					t.Errorf("%s: потери по счётчику %d, по времени %d; ожидается 0 и 8",
						ev.Code, ev.LostByCnt, ev.LostByTime)
				}
			}
		})
	}
}

// TestGapFrameDelay: задержка кадра без потерь по счётчику (dt > k·Δt,
// smpCnt непрерывен, не целые секунды, без RCT) — TIME_JITTER, а не
// STREAM_LOST; интервал идёт в гистограмму, паузой не считается
// [PLAN, уточнения п. 7]. Как 16 задержек 1,25–1,37 мс в dump (1).pcap.
func TestGapFrameDelay(t *testing.T) {
	const frameDt = int64(time.Second) * 2 / 4800 // 416 666 нс
	tests := []struct {
		name string
		cfg  svtest.StreamConfig
		dt   int64 // интервал после задержки
	}{
		{"4800/2: dt 1,3 мс", rateStream(4800, 2, 0, 12000), 1_300_000},
		{"4800/2: dt 1,37 мс", rateStream(4800, 2, 0, 12000), 1_370_000},
		{"4000/1: dt 2 мс", lreStream(12000), 2_000_000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fdt := frameDt
			if tt.cfg.NoASDU <= 1 {
				fdt = int64(time.Second) / 4000
			}
			d := time.Duration(tt.dt - fdt)
			res := run(t, DefaultConfig(), svtest.Generate(tt.cfg,
				svtest.Defect{Kind: svtest.DefectPhaseShift, At: 6000, Dur: d}))
			wantTimeCodes(t, res, CodeTimeJitter)
			evs := eventsByCode(res)[CodeTimeJitter]
			if len(evs) != 1 || evs[0].Count != 1 || absInt64(evs[0].Dt-tt.dt) > 1 {
				t.Fatalf("TIME_JITTER %+v, ожидается одно с dt %d", evs, tt.dt)
			}
			// Все переходы — в гистограмме, пауз нет.
			m := &res.Streams[0].Timing
			if m.Pauses != 0 || m.Jitter != 1 || absInt64(m.DtMax-tt.dt) > 1 || m.Intervals != res.Streams[0].Frames-1 {
				t.Errorf("метрики %+v", m)
			}
			if c := res.Streams[0].Counter; !c.OrderOK || c.Gaps != 0 {
				t.Errorf("счётчик %+v", c)
			}
		})
	}
}

// TestGapFrameDelayLimit: задержка кадра без потерь по счётчику длиннее
// JitterDelayMaxFrames·Δt_frame (10 по умолчанию) — STREAM_LOST, а не
// TIME_JITTER [PLAN, уточнения п. 7].
func TestGapFrameDelayLimit(t *testing.T) {
	tests := []struct {
		name string
		cfg  svtest.StreamConfig
		dt   int64 // интервал после задержки
		want Code
	}{
		{"4000/1: dt 10·Δt — TIME_JITTER", lreStream(12000), 2_500_000, CodeTimeJitter},
		{"4000/1: dt 10·Δt + 1 мкс — STREAM_LOST", lreStream(12000), 2_501_000, CodeStreamLost},
		{"4000/1: dt 0,5 с — STREAM_LOST", lreStream(12000), 500_000_000, CodeStreamLost},
		{"4000/1: dt 1,005 с — STREAM_LOST", lreStream(12000), 1_005_000_000, CodeStreamLost},
		{"4800/2: dt 1,3 мс — TIME_JITTER", rateStream(4800, 2, 0, 12000), 1_300_000, CodeTimeJitter},
		{"4800/2: dt 0,5 с — STREAM_LOST", rateStream(4800, 2, 0, 12000), 500_000_000, CodeStreamLost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rate := max(tt.cfg.Rate, 4000)
			frameDt := int64(time.Second) * int64(max(tt.cfg.NoASDU, 1)) / int64(rate)
			d := time.Duration(tt.dt - frameDt)
			res := run(t, DefaultConfig(), svtest.Generate(tt.cfg,
				svtest.Defect{Kind: svtest.DefectPhaseShift, At: 6000, Dur: d}))
			wantTimeCodes(t, res, tt.want)
			if tt.want != CodeStreamLost {
				return
			}
			evs := gapEvents(res)
			if len(evs) != 1 || evs[0].LostByCnt != 0 || evs[0].Seconds != 0 || absInt64(evs[0].Dt-tt.dt) > 1 {
				t.Fatalf("события разрыва %+v, ожидается STREAM_LOST без потерь по счётчику, dt %d", evs, tt.dt)
			}
			if m := &res.Streams[0].Timing; m.Pauses != 1 || m.Jitter != 0 {
				t.Errorf("метрики %+v: ожидается 1 пауза, 0 джиттера", m)
			}
		})
	}
}

// TestGapTimeBack: кадр с меткой назад не даёт разрыва и джиттера ни на
// своём переходе (dt < 0), ни на следующем (dt завышен) [02, 3.4].
func TestGapTimeBack(t *testing.T) {
	for _, d := range []time.Duration{300 * time.Microsecond, time.Millisecond, 3 * time.Millisecond} {
		t.Run(d.String(), func(t *testing.T) {
			pkts := svtest.Generate(lreStream(12000),
				svtest.Defect{Kind: svtest.DefectTimeBack, At: 6000, Dur: d})
			res := run(t, DefaultConfig(), pkts)
			wantTimeCodes(t, res, CodeCaptureTimeBack)
			m := mustStream(t, res, "AMU1", Source{0, LANNone})
			if m.Timing.NegativeDt != 1 {
				t.Errorf("отрицательных dt %d, ожидается 1", m.Timing.NegativeDt)
			}
		})
	}
	// Обе LAN в одном файле: метка назад у копий A и B кадра 6000. Метка
	// файла откатывается только на копии A; копия B идёт следом с той же
	// меткой, но в потоке LAN B её dt < 0, и завышенный dt следующего
	// перехода тоже не используется.
	for _, d := range []time.Duration{time.Millisecond, 3 * time.Millisecond} {
		t.Run(d.String()+" A+B в одном файле", func(t *testing.T) {
			c := svtest.StreamLE("AMU1", 12000)
			res := run(t, DefaultConfig(), svtest.Generate(c,
				svtest.Defect{Kind: svtest.DefectTimeBack, At: 6000, Dur: d}))
			wantTimeCodes(t, res, CodeCaptureTimeBack)
			for _, lan := range []LAN{LANA, LANB} {
				if m := mustStream(t, res, "AMU1", Source{0, lan}); m.Timing.NegativeDt != 1 || m.Timing.Jitter != 0 {
					t.Errorf("LAN %v: отрицательных dt %d, джиттер %d; ожидается 1 и 0",
						lan, m.Timing.NegativeDt, m.Timing.Jitter)
				}
			}
		})
	}
}

// TestGapRules — правила классификатора на переходах без кадров.
func TestGapRules(t *testing.T) {
	cfg := DefaultConfig()
	const rate = 4000
	tests := []struct {
		name    string
		noASDU  int
		dt      int64
		step    int
		hasSeq  bool
		seqGap  int32
		back    bool
		want    Code
		lostCnt int64
		lostT   int64
		seconds int32
	}{
		{"норма", 1, 250_000, 1, true, 0, false, 0, 0, 0, 0},
		{"дубль smpCnt — не разрыв (группа «счётчик»)", 1, 250_000, 0, false, 0, false, 0, -1, 0, 0},
		{"шаг назад — не разрыв", 1, 250_000, 3990, false, 0, false, 0, -11, 0, 0},
		{"шаг 2000 (= rate/2) — не SMPCNT_GAP", 1, 250_000, 2000, false, 0, false, 0, -2001, 0, 0},
		{"шаг 1999 — SMPCNT_GAP", 1, 250_000, 1999, false, 0, false, CodeSmpCntGap, 1998, 0, 0},
		{"dt = 5·Δt — ещё не пауза", 1, 1_250_000, 1, false, 0, false, 0, 0, 4, 0},
		{"dt > 5·Δt, потеря 1 — STREAM_LOST", 1, 1_250_001, 2, false, 0, false, CodeStreamLost, 1, 4, 0},
		// Задержка кадра без потерь по счётчику — джиттер, не разрыв
		// [PLAN, уточнения п. 7].
		{"dt > 5·Δt, smpCnt непрерывен — не разрыв", 1, 1_250_001, 1, false, 0, false, 0, 0, 4, 0},
		{"SeqGap 2 — PUBLISHER_PAUSE", 1, 2_000_000, 1, true, 2, false, CodePublisherPause, 0, 7, 0},
		{"SeqGap 3, smpCnt непрерывен — не разрыв", 1, 2_000_000, 1, true, 3, false, 0, 0, 7, 0},
		{"SeqGap 8 — STREAM_LOST", 1, 2_000_000, 8, true, 8, false, CodeStreamLost, 7, 7, 0},
		{"1 с − 4,9 мс — WHOLE_SECOND_SKIP", 1, 995_100_000, 1, false, 0, false, CodeWholeSecondSkip, 0, 3979, 1},
		// Дольше 10·Δt_frame при непрерывном smpCnt — не задержка кадра,
		// а STREAM_LOST [PLAN, уточнения п. 7].
		{"dt = 10·Δt, smpCnt непрерывен — не разрыв", 1, 2_500_000, 1, false, 0, false, 0, 0, 9, 0},
		{"dt > 10·Δt, smpCnt непрерывен — STREAM_LOST", 1, 2_500_001, 1, false, 0, false, CodeStreamLost, 0, 9, 0},
		{"SeqGap 3, dt > 10·Δt, smpCnt непрерывен — STREAM_LOST", 1, 3_000_000, 1, true, 3, false, CodeStreamLost, 0, 11, 0},
		{"0,5 с, smpCnt непрерывен — STREAM_LOST", 1, 500_000_000, 1, false, 0, false, CodeStreamLost, 0, 1999, 0},
		{"1 с + 5 мс, smpCnt непрерывен — STREAM_LOST", 1, 1_005_000_000, 1, false, 0, false, CodeStreamLost, 0, 4019, 0},
		{"1 с + 5 мс, потеря 20 — STREAM_LOST", 1, 1_005_000_000, 21, false, 0, false, CodeStreamLost, 20, 4019, 0},
		{"1 с, smpCnt 2 → 0 — WHOLE_SECOND_SKIP", 1, 1_000_365_000, 3998, false, 0, false, CodeWholeSecondSkip, -3, 4000, 1},
		{"1 с, smpCnt 3996 → 0 — WHOLE_SECOND_SKIP", 1, 1_000_448_000, 4, false, 0, false, CodeWholeSecondSkip, 3, 4001, 1},
		{"1 с, скачок smpCnt на 30 — STREAM_LOST", 1, 1_000_000_000, 31, false, 0, false, CodeStreamLost, 30, 3999, 1},
		{"метка назад — только счётчик", 1, -5_000, 5, false, 0, true, CodeSmpCntGap, 4, 0, 0},
		{"dt = 0 — только счётчик", 1, 0, 1, false, 0, false, 0, 0, 0, 0},
		{"noASDU 2: dt > 3·Δt, потеря 2 — STREAM_LOST", 2, 1_600_000, 3, false, 0, false, CodeStreamLost, 2, 4, 0},
		{"noASDU 2: dt > 3·Δt, smpCnt непрерывен — не разрыв", 2, 1_600_000, 1, false, 0, false, 0, 0, 4, 0},
		{"noASDU 2: dt = 3·Δt — не пауза", 2, 1_500_000, 1, false, 0, false, 0, 0, 4, 0},
		{"noASDU 2: dt = 10·Δt, smpCnt непрерывен — не разрыв", 2, 5_000_000, 1, false, 0, false, 0, 0, 18, 0},
		{"noASDU 2: dt > 10·Δt, smpCnt непрерывен — STREAM_LOST", 2, 5_000_001, 1, false, 0, false, CodeStreamLost, 0, 18, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &stream{rate: rate}
			prev := frameObs{Num: 1, TS: 1_000_000_000}
			cur := frameObs{Num: 2, TS: prev.TS + tt.dt, Back: tt.back, NoASDU: uint16(tt.noASDU)} //nolint:gosec // мало
			tr := frameTransition{
				Prev: &prev, Cur: &cur, Dt: tt.dt, NoASDU: tt.noASDU,
				FrameDt: s.frameDt(tt.noASDU), CntStep: tt.step, HasSeq: tt.hasSeq, SeqGap: tt.seqGap,
			}
			g := classifyGap(&cfg, rate, &tr)
			if g.code != tt.want || g.lostByCnt != tt.lostCnt || g.lostByTime != tt.lostT || g.seconds != tt.seconds {
				t.Errorf("classifyGap = %s cnt %d time %d N %d; ожидается %s cnt %d time %d N %d",
					g.code, g.lostByCnt, g.lostByTime, g.seconds, tt.want, tt.lostCnt, tt.lostT, tt.seconds)
			}
		})
	}
}
