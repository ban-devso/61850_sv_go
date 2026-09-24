package analysis

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Номинальная частота и буфер прогрева [PLAN 2.2], [02, 3.3].

// rateStream — поток без RCT с частотой rate, noASDU n, началом smpCnt
// start и frames кадрами.
func rateStream(rate, n, start, frames int) svtest.StreamConfig {
	c := leStream("MU", macA, frames)
	c.Rate, c.NoASDU, c.StartSmpCnt = rate, n, start
	return c
}

// withSmpRate добавляет в ASDU поле smpRate и (при modLen > 0) smpMod.
func withSmpRate(c svtest.StreamConfig, rate uint16, mod *uint16) svtest.StreamConfig {
	a := svtest.ASDU{SmpRate: &rate, SmpMod: mod}
	c.Template = &svtest.Frame{ASDUs: []svtest.ASDU{a}}
	return c
}

func u16(v uint16) *uint16 { return &v }

func TestRate(t *testing.T) {
	tests := []struct {
		name     string
		cfg      svtest.StreamConfig
		defects  []svtest.Defect
		rate     int
		by       RateSource
		flags    RateFlags
		mismatch bool
	}{
		{name: "1000/1 перенос", cfg: rateStream(1000, 1, 990, 100), rate: 1000, by: RateWrap},
		{name: "4000/1 перенос", cfg: rateStream(4000, 1, 3990, 100), rate: 4000, by: RateWrap},
		{name: "4800/2 перенос", cfg: rateStream(4800, 2, 4780, 100), rate: 4800, by: RateWrap},
		{name: "12800/8 перенос", cfg: rateStream(12800, 8, 12720, 100), rate: 12800, by: RateWrap},
		{name: "14400/6 перенос", cfg: rateStream(14400, 6, 14340, 100), rate: 14400, by: RateWrap},
		{name: "15360/8 перенос", cfg: rateStream(15360, 8, 15280, 100), rate: 15360, by: RateWrap},
		{name: "1200/1 перенос", cfg: rateStream(1200, 1, 1190, 100), rate: 1200, by: RateWrap},
		{
			name: "4000/1 с произвольной фазы smpCnt",
			cfg:  rateStream(4000, 1, 1234, 3000), rate: 4000, by: RateWrap,
		},
		{
			name: "smpRate без smpMod",
			cfg:  withSmpRate(rateStream(4000, 1, 0, 100), 4000, nil),
			rate: 4000, by: RateSmpRate,
		},
		{
			name: "smpRate при smpMod = 1 (отсчётов в секунду)",
			cfg:  withSmpRate(rateStream(4800, 2, 0, 100), 4800, u16(1)),
			rate: 4800, by: RateSmpRate,
		},
		{
			name: "smpMod = 0 (на период) не используется",
			cfg:  withSmpRate(rateStream(4000, 1, 3990, 100), 80, u16(0)),
			rate: 4000, by: RateWrap, flags: RateSmpRateUnused,
		},
		{
			name: "smpMod = 2 при smpRate ≠ 1 не используется",
			cfg:  withSmpRate(rateStream(4000, 1, 3990, 100), 2, u16(2)),
			rate: 4000, by: RateWrap, flags: RateSmpRateUnused,
		},
		{
			name: "нестандартная 2000 с переносом",
			cfg:  rateStream(2000, 1, 1900, 300), rate: 2000, by: RateInterval,
		},
		{
			name: "нестандартная 3000 с переносом",
			cfg:  rateStream(3000, 1, 2900, 300), rate: 3000, by: RateInterval,
		},
		{
			name: "дамп короче секунды без переноса — по медиане dt",
			cfg:  rateStream(4000, 1, 0, 2000), rate: 4000, by: RateInterval,
			flags: RateNoWrap | RateSnapped,
		},
		{
			name: "короткий 4800/2 без переноса",
			cfg:  rateStream(4800, 2, 0, 1000), rate: 4800, by: RateInterval,
			flags: RateNoWrap | RateSnapped,
		},
		{
			name: "короткий нестандартный без переноса — max + 1",
			cfg:  rateStream(3000, 1, 0, 1000), rate: 1000, by: RateInterval,
			flags: RateNoWrap, mismatch: true,
		},
		{
			name: "пауза на переносе 3995 → 0: max + 1 не модуль",
			cfg:  rateStream(4000, 1, 3990, 2000),
			defects: []svtest.Defect{
				{Kind: svtest.DefectPause, At: 6, Dur: 1001 * time.Millisecond},
			},
			rate: 4000, by: RateInterval, flags: RateSnapped,
		},
		{
			name: "пауза на переносе, затем перенос 3999 → 0 подтверждает",
			cfg:  rateStream(4000, 1, 3990, 6000),
			defects: []svtest.Defect{
				{Kind: svtest.DefectPause, At: 6, Dur: 1001 * time.Millisecond},
			},
			rate: 4000, by: RateWrap, flags: RateSnapped | RateConfirmed,
		},
		{
			name: "короткий без переноса подтверждается позже",
			cfg:  rateStream(4000, 1, 0, 6000),
			defects: []svtest.Defect{
				{Kind: svtest.DefectPause, At: 3000, Dur: 2 * time.Second},
			},
			rate: 4000, by: RateWrap, flags: RateNoWrap | RateSnapped | RateConfirmed,
		},
		{
			name: "пауза при непрерывном smpCnt не мешает",
			cfg:  rateStream(4000, 1, 3900, 6000),
			defects: []svtest.Defect{
				{Kind: svtest.DefectPause, At: 50, Dur: time.Second},
			},
			rate: 4000, by: RateWrap,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(tt.cfg, tt.defects...))
			m := mustStream(t, res, "MU", Source{0, LANNone})
			if m.Rate != tt.rate || m.RateBy != tt.by || m.RateFlags != tt.flags {
				t.Errorf("частота %d (%d, флаги %03b), ожидается %d (%d, %03b); max smpCnt %d, оценка %.1f",
					m.Rate, m.RateBy, m.RateFlags, tt.rate, tt.by, tt.flags, m.MaxSmpCnt, m.RateEstimate)
			}
			if m.RateMismatch != tt.mismatch {
				t.Errorf("RateMismatch = %v, ожидается %v (оценка %.1f)", m.RateMismatch, tt.mismatch, m.RateEstimate)
			}
			if want := float64(tt.cfg.Rate); math.Abs(m.RateEstimate-want) > 0.01*want {
				t.Errorf("оценка по медиане %.1f, ожидается %.0f", m.RateEstimate, want)
			}
			if m.NoASDU != tt.cfg.NoASDU {
				t.Errorf("noASDU %d, ожидается %d", m.NoASDU, tt.cfg.NoASDU)
			}
			wantCodes(t, res)
		})
	}
}

func TestInferRate(t *testing.T) {
	tests := []struct {
		name string
		in   rateInput
		want rateResult
	}{
		{
			name: "расхождение оценки с max + 1 больше 5 %",
			in:   rateInput{maxCnt: 3999, wraps: 1, clean: true, medDt: 235_000, noASDU: 1},
			want: rateResult{rate: 4000, by: RateWrap, est: 1e9 / 235_000.0, mismatch: true},
		},
		{
			name: "расхождение в пределах 5 %",
			in:   rateInput{maxCnt: 3999, wraps: 1, clean: true, medDt: 245_000, noASDU: 1},
			want: rateResult{rate: 4000, by: RateWrap, est: 1e9 / 245_000.0},
		},
		{
			name: "нет интервалов и переноса",
			in:   rateInput{maxCnt: 7, noASDU: 8},
			want: rateResult{rate: 8, by: RateInterval, flags: RateNoWrap},
		},
		{
			name: "smpRate = 0 не используется",
			in:   rateInput{maxCnt: 3999, wraps: 1, noASDU: 1, smp: &asduObs{SmpRate: 0, Tags: 1 << 6}},
			want: rateResult{rate: 4000, by: RateWrap, flags: RateSmpRateUnused},
		},
		{
			name: "smpMod = 2, smpRate = 1 — отсчёт в секунду",
			in:   rateInput{maxCnt: 0, noASDU: 1, smp: &asduObs{SmpRate: 1, SmpMod: 2, SmpModLen: 1, Tags: 1 << 6}},
			want: rateResult{rate: 1, by: RateSmpRate},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inferRate(&tt.in, 0.05)
			if got != tt.want {
				t.Errorf("inferRate = %+v, ожидается %+v", got, tt.want)
			}
		})
	}
}

// warmEnd подаёт кадры по одному и возвращает номер кадра (с 0), на
// котором поток svID закончил прогрев, или −1.
func warmEnd(t *testing.T, cfg Config, pkts []svtest.Packet) int {
	t.Helper()
	e := newTestEngine(cfg, defaultNames(1))
	end, n := -1, 0
	feedOneByOne(t, e, pcapSource(t, pkts), func() {
		for _, s := range e.order {
			if !s.warming && end < 0 {
				end = n
			}
		}
		n++
	})
	return end
}

func TestWarmupLimits(t *testing.T) {
	small := DefaultConfig()
	small.WarmupMaxASDU = 100
	short := DefaultConfig()
	short.WarmupMaxDuration = 10 * time.Millisecond
	tests := []struct {
		name string
		cfg  Config
		sc   svtest.StreamConfig
		end  int
	}{
		{"перенос smpCnt", DefaultConfig(), rateStream(4000, 1, 3990, 100), 10},
		{"WarmupMaxASDU при noASDU 1", small, rateStream(4000, 1, 0, 1000), 99},
		{"WarmupMaxASDU при noASDU 8", small, rateStream(12800, 8, 0, 1000), 12},
		{"WarmupMaxDuration", short, rateStream(4000, 1, 0, 1000), 40},
		{"WarmupMaxDuration 1,2 с по умолчанию", DefaultConfig(), rateStream(2000, 1, 0, 5000), 2400},
		{"шаг назад не перенос", DefaultConfig(), rateStream(4000, 1, 3000, 2000), 1010},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var defects []svtest.Defect
			if tt.name == "шаг назад не перенос" {
				defects = append(defects, svtest.Defect{Kind: svtest.DefectSmpCntBack, At: 100, N: 10})
			}
			got := warmEnd(t, tt.cfg, svtest.Generate(tt.sc, defects...))
			if got != tt.end {
				t.Errorf("прогрев закончился на кадре %d, ожидается %d", got, tt.end)
			}
		})
	}
}

// TestReplayOrder: после прогрева детекторы получают все кадры и ASDU
// потока ровно один раз в исходном порядке.
func TestReplayOrder(t *testing.T) {
	a := rateStream(4000, 1, 3000, 3000)
	b := rateStream(4800, 2, 100, 3000)
	b.SvID, b.Src = "MU2", macB
	pa, pb := svtest.Generate(a), svtest.Generate(b)
	mixed := svtest.Mix(pa, pb)

	e := newTestEngine(DefaultConfig(), defaultNames(1))
	log := attachSpy(e)
	feedFiles(t, e, mixed)
	e.Finish()

	for _, c := range []struct {
		svID string
		cfg  svtest.StreamConfig
	}{{"MU", a}, {"MU2", b}} {
		got := log[spyKey(c.svID, Source{0, LANNone})]
		if len(got) != c.cfg.Frames {
			t.Fatalf("%s: dispatch %d кадров, ожидается %d", c.svID, len(got), c.cfg.Frames)
		}
		var want, seen []uint16
		for i := range c.cfg.Frames * c.cfg.NoASDU {
			want = append(want, uint16((c.cfg.StartSmpCnt+i)%c.cfg.Rate))
		}
		for i, f := range got {
			seen = append(seen, f.smpCnts...)
			if f.hasPrev != (i > 0) {
				t.Errorf("%s кадр %d: hasPrev = %v", c.svID, i, f.hasPrev)
			}
			if i > 0 && (got[i-1].num >= f.num || f.tr.CntStep != 1) {
				t.Errorf("%s кадр %d: номер %d после %d, шаг smpCnt %d", c.svID, i, f.num, got[i-1].num, f.tr.CntStep)
			}
		}
		if !slices.Equal(seen, want) {
			t.Errorf("%s: порядок ASDU нарушен", c.svID)
		}
	}
}
