package analysis

import (
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// TIME_JITTER: |dt − Δt_frame| ≥ max(JitterMin, Δt_frame), агрегация за
// JitterAggregate на поток [02, 3.4], [05, 11.6].

func TestTimeJitter(t *testing.T) {
	shift := func(at int, d time.Duration) svtest.Defect {
		return svtest.Defect{Kind: svtest.DefectPhaseShift, At: at, Dur: d}
	}
	jittered := func(c svtest.StreamConfig, j time.Duration) svtest.StreamConfig {
		c.Jitter, c.Seed = j, 11
		return c
	}
	type win struct {
		count uint32
		dt    int64 // худший dt окна
	}
	tests := []struct {
		name string
		pkts []svtest.Packet
		want []win
	}{
		{
			name: "4000/1, джиттер ±100 мкс — ниже порога",
			pkts: svtest.Generate(jittered(lreStream(40000), 100*time.Microsecond)),
		},
		{
			// Интервалы от 77 мкс при номинале 416,7 мкс [05, 11.6].
			name: "4800/2, джиттер ±170 мкс (burst до 77 мкс) — ниже порога",
			pkts: svtest.Generate(jittered(rateStream(4800, 2, 0, 24000), 170*time.Microsecond)),
		},
		{
			name: "сдвиг +290 мкс (dt 540 мкс) — ниже порога",
			pkts: svtest.Generate(lreStream(12000), shift(6000, 290*time.Microsecond)),
		},
		{
			name: "три сдвига +400 мкс в 5 с — одно событие, Count 3",
			pkts: svtest.Generate(lreStream(40000),
				shift(6000, 400*time.Microsecond), shift(7000, 500*time.Microsecond),
				shift(20000, 400*time.Microsecond)),
			want: []win{{3, 750_000}},
		},
		{
			name: "сдвиги через 7 с — два окна",
			pkts: svtest.Generate(lreStream(40000),
				shift(6000, 400*time.Microsecond), shift(7000, 400*time.Microsecond),
				shift(34000, 600*time.Microsecond)),
			want: []win{{2, 650_000}, {1, 850_000}},
		},
		{
			name: "4800/2: сдвиг +500 мкс (dt 917 мкс) — событие",
			pkts: svtest.Generate(rateStream(4800, 2, 0, 12000), shift(6000, 500*time.Microsecond)),
			want: []win{{1, 916_666}},
		},
		{
			name: "4800/2: сдвиг +400 мкс (dt 817 мкс) — ниже порога 833 мкс",
			pkts: svtest.Generate(rateStream(4800, 2, 0, 12000), shift(6000, 400*time.Microsecond)),
		},
		{
			name: "потеря 2 кадров (dt 750 мкс) — SMPCNT_GAP, не джиттер",
			pkts: svtest.Generate(lreStream(12000), svtest.Defect{Kind: svtest.DefectLoss, At: 6000, N: 2}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts)
			var got []win
			for _, ev := range eventsByCode(res)[CodeTimeJitter] {
				got = append(got, win{ev.Count, ev.Dt})
				if ev.Severity != Warning || ev.EndTS < ev.StartTS {
					t.Errorf("событие %+v", ev)
				}
				if ev.EndTS-ev.StartTS >= DefaultConfig().JitterAggregate.Nanoseconds() {
					t.Errorf("окно %d нс длиннее агрегации", ev.EndTS-ev.StartTS)
				}
			}
			if len(got) != len(tt.want) {
				t.Fatalf("окна джиттера %v, ожидается %v", got, tt.want)
			}
			for i := range got {
				// Метки генератора — целые нс от 1e9/частота: допуск 1 нс.
				if got[i].count != tt.want[i].count || absInt64(got[i].dt-tt.want[i].dt) > 1 {
					t.Errorf("окно %d: %+v, ожидается %+v", i, got[i], tt.want[i])
				}
			}
			m := &res.Streams[0]
			var n uint64
			for _, w := range tt.want {
				n += uint64(w.count)
			}
			if m.Timing.Jitter != n {
				t.Errorf("переходов с джиттером %d, ожидается %d", m.Timing.Jitter, n)
			}
		})
	}
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// TestCaptureTimeBack: метка кадра файла меньше предыдущей — одно
// событие на кадр, в том числе на кадре не SV [02, 3.4], [05, 11.1].
func TestCaptureTimeBack(t *testing.T) {
	pkts := svtest.Generate(lreStream(12000),
		svtest.Defect{Kind: svtest.DefectTimeBack, At: 6000, Dur: 6*time.Microsecond + 250*time.Microsecond})
	// Кадр не SV с меткой на 4 мкс раньше предыдущего кадра.
	i := 9000
	back := nonSV(pkts[i-1].TS - 4_000)
	pkts = append(pkts[:i:i], append([]svtest.Packet{back}, pkts[i:]...)...)

	res := run(t, DefaultConfig(), pkts)
	wantTimeCodes(t, res, CodeCaptureTimeBack)
	evs := eventsByCode(res)[CodeCaptureTimeBack]
	if len(evs) != 2 {
		t.Fatalf("событий %d, ожидается 2", len(evs))
	}
	wantDt := []int64{-6_000, -4_000}
	wantNum := []uint64{6001, 9001}
	for k, ev := range evs {
		if ev.Dt != wantDt[k] || ev.StartFrame != wantNum[k] || ev.Source != (Source{File: 0}) ||
			ev.After-ev.Before != ev.Dt {
			t.Errorf("событие %d: %+v; ожидается dt %d, кадр %d", k, ev, wantDt[k], wantNum[k])
		}
	}
	fi := res.Files[0]
	if fi.Timing.TimeBack != 2 || fi.Timing.MaxBack != 6_000 {
		t.Errorf("метрики файла %+v", fi.Timing)
	}
	m := mustStream(t, res, "AMU1", Source{0, LANNone})
	if m.Timing.NegativeDt != 1 {
		t.Errorf("отрицательных dt потока %d, ожидается 1", m.Timing.NegativeDt)
	}
}
