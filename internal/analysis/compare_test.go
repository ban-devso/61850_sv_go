package analysis

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

func TestCompare(t *testing.T) {
	t.Parallel()
	from, to := sampleAt(4000), sampleAt(4000)+secNs/4-1 // 1000 отсчётов
	t.Run("задержка и потери", func(t *testing.T) {
		t.Parallel()
		fx, s1, s2 := twoMU(t, func(c *svtest.StreamConfig) []svtest.Defect {
			c.Delay = 120 * time.Microsecond
			return []svtest.Defect{{Kind: svtest.DefectLoss, At: 4500, N: 10}}
		})
		c, err := fx.res.Compare(context.Background(), CompareQuery{A: s1, B: s2, From: from, To: to, Px: 4000, Open: fx.open})
		if err != nil {
			t.Fatal(err)
		}
		if c.Pairs != 990 || c.OnlyA != 10 || c.OnlyB != 0 || len(c.Warnings) != 0 {
			t.Fatalf("пар %d, без пары %d/%d, %v", c.Pairs, c.OnlyA, c.OnlyB, c.Warnings)
		}
		if math.Abs(c.DelayUs.Mean-120) > 1e-6 || c.DelayUs.Std > 1e-6 || !c.Scaled {
			t.Fatalf("задержка %+v", c.DelayUs)
		}
		for ch, d := range c.Diff {
			if d.MaxAbs > 1e-9 {
				t.Fatalf("канал %d: %+v", ch, d)
			}
		}
		// Разрыв пар (потеря 10 кадров) — точка без значений.
		if len(c.X) != 991 || !math.IsNaN(c.Min[0][500]) {
			t.Fatalf("точек %d", len(c.X))
		}
	})
	t.Run("сдвиг smpCnt на 2", func(t *testing.T) {
		t.Parallel()
		fx, s1, s2 := twoMU(t, func(*svtest.StreamConfig) []svtest.Defect {
			return []svtest.Defect{{Kind: svtest.DefectSmpCntBack, At: 0, N: -2}}
		})
		c, err := fx.res.Compare(context.Background(), CompareQuery{A: s1, B: s2, From: from, To: to, Px: 100, Open: fx.open})
		if err != nil {
			t.Fatal(err)
		}
		// Пара по smpCnt — отсчёт MU2, измеренный на 500 мкс раньше:
		// кадр приходит на 500 мкс раньше, разность — вектор 2·sin(4,5°).
		want := 2 * math.Sin(4.5*math.Pi/180) * 100
		if math.Abs(c.DelayUs.Mean+500) > 1e-6 || math.Abs(c.Diff[4].RMS-want) > 0.05 || c.BucketNs == 0 {
			t.Fatalf("задержка %+v, разность Ua %+v, ожидается %v", c.DelayUs, c.Diff[4], want)
		}
		if math.Abs(c.Diff[4].RMSA-100) > 0.1 {
			t.Fatalf("RMS Ua %v", c.Diff[4].RMSA)
		}
	})
	t.Run("LAN A и B", func(t *testing.T) {
		t.Parallel()
		cfg := waveStream("MU1", 8000, wavePhase)
		cfg.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA, svtest.LanB}, LanSkew: 40 * time.Microsecond}
		a, b, _ := svtest.SplitPRP(svtest.Generate(cfg))
		fx := runSeries(t, a, b)
		c, err := fx.res.Compare(context.Background(), CompareQuery{
			A: fx.stream(t, "MU1", LANA), B: fx.stream(t, "MU1", LANB), From: from, To: to, Open: fx.open,
		})
		if err != nil {
			t.Fatal(err)
		}
		if c.Pairs != 1000 || c.Diff[0].MaxAbs != 0 || math.Abs(c.DelayUs.Mean-40) > 1e-6 {
			t.Fatalf("пар %d, разность %+v, задержка %+v", c.Pairs, c.Diff[0], c.DelayUs)
		}
		if _, err := fx.res.Compare(context.Background(), CompareQuery{A: 0, B: 0, From: from, To: to, Open: fx.open}); !errors.Is(err, ErrBadQuery) {
			t.Fatalf("сам с собой: %v", err)
		}
	})
}
