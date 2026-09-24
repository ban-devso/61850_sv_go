package analysis

import (
	"fmt"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// SMPCNT0_PHASE [02, 3.4], [05, 11.5], [PLAN 2.4, уточнения п. 3–4].

// phaseStreamCfg — поток i без RCT с частотой rate, noASDU n и задержкой
// delay (φ = delay mod 1 с), 3 с, джиттер ±30 мкс.
func phaseStreamCfg(i, rate, n int, delay time.Duration) svtest.StreamConfig {
	c := leStream(fmt.Sprintf("MU%d", i+1), svtest.MAC{0x9C, 0xD3, 0x32, 0, 1, byte(i)}, 3*rate/n)
	c.Rate, c.NoASDU = rate, n
	c.StartSmpCnt = (97 * i) % rate / n * n
	c.Delay = delay
	c.Jitter = 30 * time.Microsecond
	c.Seed = int64(i + 1)
	return c
}

// phaseFile — поток на каждую задержку delays в одном файле.
func phaseFile(rate, n int, delays ...time.Duration) []svtest.Packet {
	streams := make([][]svtest.Packet, len(delays))
	for i, d := range delays {
		streams[i] = svtest.Generate(phaseStreamCfg(i, rate, n, d))
	}
	return svtest.Mix(streams...)
}

func us(v float64) time.Duration { return time.Duration(v * float64(time.Microsecond)) }

// repeat — n одинаковых задержек.
func repeat(n int, d time.Duration) []time.Duration {
	out := make([]time.Duration, n)
	for i := range out {
		out[i] = d
	}
	return out
}

// phaseWant — ожидаемое событие SMPCNT0_PHASE потока.
type phaseWant struct {
	sev   Severity
	flags EventFlags
}

func TestPhase(t *testing.T) {
	tests := []struct {
		name  string
		pkts  []svtest.Packet
		want  map[string]phaseWant // по svID
		codes []Code
	}{
		{
			name: "синхронные потоки 4000/1",
			pkts: phaseFile(4000, 1, repeat(6, us(880))...),
		},
		{
			name: "разброс 150 мкс — не кратно, меньше 1 мс",
			pkts: phaseFile(4000, 1, us(850), us(900), us(1000), us(880)),
		},
		{
			name: "через границу секунды: 999,9 мс и 0,1 мс",
			pkts: phaseFile(4000, 1, us(999_900), us(100), us(999_950)),
		},
		{
			name: "две группы MU 871 и 836 мс (4800/2) — E",
			pkts: phaseFile(4800, 2, us(871_166.9), us(871_159.1), us(871_160.3), us(871_179.3),
				us(836_097.7), us(836_104.4), us(836_038.6), us(836_045.5)),
			want: map[string]phaseWant{
				"MU1": {Error, 0}, "MU2": {Error, 0}, "MU3": {Error, 0}, "MU4": {Error, 0},
			},
			codes: []Code{CodeSmpCnt0Phase},
		},
		{
			name: "AMU6 и AMU9 на 500 мкс раньше (2 периода при 4000) — W с кратностью",
			pkts: phaseFile(4000, 1, us(884), us(872), us(886), us(884), us(881),
				us(381), us(877), us(886), us(376), us(884)),
			want: map[string]phaseWant{
				"MU6": {Warning, FlagSamplePeriodMultiple},
				"MU9": {Warning, FlagSamplePeriodMultiple},
			},
			codes: []Code{CodeSmpCnt0Phase},
		},
		{
			name:  "1 период + 12 мкс — кратно в допуске",
			pkts:  phaseFile(4000, 1, us(500), us(500), us(762)),
			want:  map[string]phaseWant{"MU3": {Warning, FlagSamplePeriodMultiple}},
			codes: []Code{CodeSmpCnt0Phase},
		},
		{
			name: "1 период + 40 мкс — вне допуска",
			pkts: phaseFile(4000, 1, us(500), us(500), us(790)),
		},
		{
			name:  "размах 1,63 мс не кратно — W",
			pkts:  phaseFile(4000, 1, us(500), us(500), us(500), us(2130)),
			want:  map[string]phaseWant{"MU4": {Warning, 0}},
			codes: []Code{CodeSmpCnt0Phase},
		},
		{
			name:  "размах 1,5 мс = 6 периодов — W с кратностью",
			pkts:  phaseFile(4000, 1, us(500), us(500), us(2000)),
			want:  map[string]phaseWant{"MU3": {Warning, FlagSamplePeriodMultiple}},
			codes: []Code{CodeSmpCnt0Phase},
		},
		{
			name:  "размах 12 мс — E",
			pkts:  phaseFile(4000, 1, us(500), us(500), us(12_600)),
			want:  map[string]phaseWant{"MU3": {Error, 0}},
			codes: []Code{CodeSmpCnt0Phase},
		},
		{
			name: "единственный поток не сравнивается",
			pkts: phaseFile(4000, 1, ms(300)),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts)
			wantCodes(t, res, tt.codes...)
			got := map[string]phaseWant{}
			for _, ev := range eventsByCode(res)[CodeSmpCnt0Phase] {
				if _, dup := got[ev.Stream.SvID]; dup {
					t.Errorf("%s: второе событие", ev.Stream.SvID)
				}
				got[ev.Stream.SvID] = phaseWant{ev.Severity, ev.Flags}
			}
			if len(got) != len(tt.want) {
				t.Errorf("события %v, ожидаются %v", got, tt.want)
			}
			for id, w := range tt.want {
				if got[id] != w {
					t.Errorf("%s: %v, ожидается %v", id, got[id], w)
				}
			}
		})
	}
}

// TestPhaseMetrics: медиана φ по гистограмме — с точностью ≤ 1 мкс,
// min/max развёрнуты около медианы.
func TestPhaseMetrics(t *testing.T) {
	delays := []time.Duration{us(880), us(999_990), us(5), ms(871.1234), us(376.5)}
	res := run(t, DefaultConfig(), phaseFile(4000, 1, delays...))
	for i, d := range delays {
		m := mustStream(t, res, fmt.Sprintf("MU%d", i+1), Source{})
		p := m.Phase
		if p.Samples != m.Frames {
			t.Errorf("MU%d: отсчётов φ %d, кадров %d", i+1, p.Samples, m.Frames)
		}
		if diff := p.Median - d.Nanoseconds(); diff < -1000 || diff > 1000 {
			t.Errorf("MU%d: медиана φ %d нс, ожидается %d ± 1 мкс", i+1, p.Median, d.Nanoseconds())
		}
		lo, hi := p.Median-p.Min, p.Max-p.Median
		if lo < 20_000 || lo > 31_000 || hi < 20_000 || hi > 31_000 {
			t.Errorf("MU%d: min %d, медиана %d, max %d (джиттер ±30 мкс)", i+1, p.Min, p.Median, p.Max)
		}
	}
}

// TestPhaseSync: φ считается только по кадрам с smpSynch ≠ 0; потоки без
// синхронизации в сравнение не входят.
func TestPhaseSync(t *testing.T) {
	a := phaseStreamCfg(0, 4000, 1, us(500))
	b := phaseStreamCfg(1, 4000, 1, us(500))
	c := phaseStreamCfg(2, 4000, 1, ms(5))
	c.SmpSynch = 0
	d := phaseStreamCfg(3, 4000, 1, ms(6))
	half := []svtest.Defect{{Kind: svtest.DefectSmpSynch, At: 6000, Value: 0}}
	res := run(t, DefaultConfig(), svtest.Mix(
		svtest.Generate(a), svtest.Generate(b), svtest.Generate(c), svtest.Generate(d, half...),
	))
	// SYNC_CHANGE — чужая группа; здесь проверяется только отсутствие φ.
	if n := res.Counts[CodeSmpCnt0Phase]; n != 1 {
		t.Errorf("SMPCNT0_PHASE: %d, ожидается 1 (MU4)", n)
	}
	if m := mustStream(t, res, "MU3", Source{}); m.Phase != (PhaseMetrics{}) {
		t.Errorf("MU3 без синхронизации: φ %+v", m.Phase)
	}
	if m := mustStream(t, res, "MU4", Source{}); m.Phase.Samples != 6000 {
		t.Errorf("MU4: отсчётов φ %d, ожидается 6000", m.Phase.Samples)
	}
}

// TestPhaseJump: скачок φ потока > 1 мс — W с FlagPhaseJump; секундная
// пауза и малые сдвиги скачков не дают.
func TestPhaseJump(t *testing.T) {
	tests := []struct {
		name    string
		defects []svtest.Defect
		jumps   int
		flags   EventFlags
	}{
		{"без дефектов", nil, 0, 0},
		{"сдвиг 0,6 мс", []svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 5000, Dur: us(600)}}, 0, 0},
		{"сдвиг 2,1 мс", []svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 5000, Dur: us(2100)}}, 1, 0},
		{"сдвиг 1,1 мс в начале окна", []svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 4100, Dur: us(1100)}}, 1, 0},
		{"сдвиг 1,1 мс в конце окна", []svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 7900, Dur: us(1100)}}, 1, 0},
		{
			"сдвиг −1,25 мс = 5 периодов",
			[]svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 5000, Dur: -us(1250)}},
			1, FlagSamplePeriodMultiple,
		},
		{"секундная пауза", []svtest.Defect{{Kind: svtest.DefectPause, At: 5300, Dur: time.Second}}, 0, 0},
		{
			"сдвиг через границу секунды",
			[]svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 9000, Dur: us(3100)}},
			1, 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := phaseStreamCfg(0, 4000, 1, us(999_000))
			c.Frames = 20000
			res := run(t, DefaultConfig(), svtest.Generate(c, tt.defects...))
			var jumps []Event
			for _, ev := range eventsByCode(res)[CodeSmpCnt0Phase] {
				if ev.Flags&FlagPhaseJump == 0 || ev.Severity != Warning {
					t.Errorf("событие %+v", ev)
				}
				jumps = append(jumps, ev)
			}
			if len(jumps) != tt.jumps {
				t.Fatalf("скачков %d, ожидается %d: %+v", len(jumps), tt.jumps, jumps)
			}
			if m := mustStream(t, res, "MU1", Source{}); m.Phase.Jumps != uint32(tt.jumps) { //nolint:gosec // мало
				t.Errorf("метрика скачков %d", m.Phase.Jumps)
			}
			for _, ev := range jumps {
				if ev.Flags&FlagSamplePeriodMultiple != tt.flags {
					t.Errorf("флаги %b", ev.Flags)
				}
				if d := wrapHalf(ev.After - ev.Before); abs64(d) < time.Millisecond.Nanoseconds() {
					t.Errorf("скачок %d нс", d)
				}
			}
		})
	}
}
