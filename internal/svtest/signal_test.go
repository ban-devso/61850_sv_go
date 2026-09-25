package svtest_test

import (
	"math"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/decode"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// TestThreePhase: значения каналов в единицах 9-2LE, фазы через 120°,
// нейтраль — сумма фаз.
func TestThreePhase(t *testing.T) {
	t.Parallel()
	sig := svtest.ThreePhase{I: 100, U: 57735, IAngle: -30}.Signal()
	// t = 0: Ua = √2·U·cos 0, Ub = √2·U·cos(−120°) = −Ua/2.
	ua := math.Sqrt2 * 57735 * 100
	if got := float64(sig(0, 4)); math.Abs(got-ua) > 1 {
		t.Fatalf("Ua(0) = %v, ожидается %v", got, ua)
	}
	if got := float64(sig(0, 5)); math.Abs(got+ua/2) > 1 {
		t.Fatalf("Ub(0) = %v, ожидается %v", got, -ua/2)
	}
	ia := math.Sqrt2 * 100 * 1000 * math.Cos(-30*math.Pi/180)
	if got := float64(sig(0, 0)); math.Abs(got-ia) > 1 {
		t.Fatalf("Ia(0) = %v, ожидается %v", got, ia)
	}
	// Четверть периода 50 Гц: Ua = 0.
	if got := sig(0.005, 4); got < -1 || got > 1 {
		t.Fatalf("Ua(5 мс) = %d", got)
	}
	for _, c := range []int{3, 7} {
		if got := sig(0.0123, c); got < -3 || got > 3 {
			t.Fatalf("нейтраль канала %d = %d", c, got)
		}
	}
	if sig(0, 8) != 0 {
		t.Fatal("канал 8 не 0")
	}
}

// TestGenerateSignal: значения seqData — Signal по времени отсчёта
// (noASDU > 1), сдвиг smpCnt не меняет момент измерения, quality
// из датасета сохраняется.
func TestGenerateSignal(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(4)
	cfg.NoASDU = 2
	cfg.StartSmpCnt = 10
	cfg.Signal = func(ts float64, c int) int32 { return int32(math.Round(ts*4000))*10 + int32(c) } //nolint:gosec // мало
	pkts := svtest.Generate(cfg,
		svtest.Defect{Kind: svtest.DefectSmpCntBack, At: 0, N: -2},
		svtest.Defect{Kind: svtest.DefectQuality, At: 1, N: 3, Value: 0x0800},
	)
	var df decode.Frame
	for i, p := range pkts {
		if err := df.Decode(p.Data); err != nil {
			t.Fatal(err)
		}
		for j := range df.ASDUs {
			a := &df.ASDUs[j]
			k := 10 + 2*i + j // номер отсчёта по времени
			if int(a.SmpCnt) != k+2 {
				t.Fatalf("кадр %d ASDU %d: smpCnt %d, ожидается %d", i, j, a.SmpCnt, k+2)
			}
			for c := range a.Channels() {
				if want := int32(k*10 + c); a.Value(c) != want { //nolint:gosec // мало
					t.Fatalf("кадр %d ASDU %d канал %d: %d, ожидается %d", i, j, c, a.Value(c), want)
				}
			}
			if q := a.Quality(3); (i >= 1) != (q == 0x0800) {
				t.Fatalf("кадр %d: quality канала 3 %#x", i, q)
			}
		}
	}
}
