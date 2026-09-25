package analysis

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

func TestRMS(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		freq float64
		grid int
		rate int
	}{
		{"50 Гц", 50, 0, 4000},
		{"49,9 Гц", 49.9, 50, 4000},
		{"60 Гц", 60, 60, 4800},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := wavePhase
			p.Freq = tt.freq
			p.Offset = 7 // постоянная составляющая не мешает переходам через 0
			c := waveStream("MU1", 8000, p)
			c.Rate = tt.rate
			fx := runSeries(t, svtest.Generate(c))
			s := fx.stream(t, "MU1", LANNone)
			from, to := sampleAt(4000), sampleAt(4000)+secNs/2-1
			d, err := fx.res.RMS(context.Background(), RMSQuery{
				Stream: s, From: from, To: to, Px: 4000, Grid: tt.grid, Ref: -1, Open: fx.open,
			})
			if err != nil {
				t.Fatal(err)
			}
			grid := max(tt.grid, 50)
			if d.Grid != grid || d.Window != tt.rate/grid || d.Freq.Ref != 4 || d.BucketNs != 0 {
				t.Fatalf("сеть %d, окно %d, опорный %d, корзина %d", d.Grid, d.Window, d.Freq.Ref, d.BucketNs)
			}
			// Окно не полное — null, а не 0 (дефект test_RMS.py).
			for k := range d.Window - 1 {
				if !math.IsNaN(d.Min[4][k]) {
					t.Fatalf("отсчёт %d без полного окна: %v", k, d.Min[4][k])
				}
			}
			tol := 0.05
			if tt.freq != float64(grid) {
				tol = 0.5 // окно не кратно периоду сигнала
			}
			for k := d.Window - 1; k < len(d.X); k++ {
				if math.Abs(d.Min[4][k]-100) > tol || math.Abs(d.Min[0][k]-5) > tol/20 {
					t.Fatalf("отсчёт %d: Ua %v, Ia %v", k, d.Min[4][k], d.Min[0][k])
				}
			}
			if math.Abs(d.Mean[4]-100) > tol || d.Mean[3] > 0.01 {
				t.Fatalf("среднее Ua %v, In %v", d.Mean[4], d.Mean[3])
			}
			f := d.Freq
			if math.Abs(f.Mean-tt.freq) > 0.005 || math.Abs(f.Min-tt.freq) > 0.01 || math.Abs(f.Max-tt.freq) > 0.01 {
				t.Fatalf("частота %v [%v, %v], ожидается %v", f.Mean, f.Min, f.Max, tt.freq)
			}
			if n := len(f.Hz); n < int(tt.freq/2)-2 || n > int(tt.freq/2)+1 {
				t.Fatalf("периодов %d", n)
			}
		})
	}
}

// TestRMSGapAndDecimate: после паузы окно набирается заново; прореживание.
func TestRMSGapAndDecimate(t *testing.T) {
	t.Parallel()
	fx := runSeries(t, svtest.Generate(waveStream("MU1", 8000, wavePhase),
		svtest.Defect{Kind: svtest.DefectPause, At: 3000, Dur: time.Second}))
	s := fx.stream(t, "MU1", LANNone)
	ctx := context.Background()
	d, err := fx.res.RMS(ctx, RMSQuery{Stream: s, From: sampleAt(2900), To: sampleAt(7099), Px: 4000, Ref: -1, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	// 100 отсчётов до паузы, 100 после: у каждого участка первые 79 — null.
	if len(d.X) != 200 {
		t.Fatalf("точек %d", len(d.X))
	}
	for _, k := range []int{100, 178} {
		if !math.IsNaN(d.Min[4][k]) {
			t.Fatalf("отсчёт %d после паузы: %v", k, d.Min[4][k])
		}
	}
	if math.Abs(d.Min[4][179]-100) > 0.05 {
		t.Fatalf("первое окно после паузы: %v", d.Min[4][179])
	}
	d, err = fx.res.RMS(ctx, RMSQuery{Stream: s, From: sampleAt(4000), To: sampleAt(4000) + secNs - 1, Px: 50, Ref: 0, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	if d.BucketNs != 20_000_000 || len(d.X) != 50 || d.Freq.Ref != 0 {
		t.Fatalf("корзина %d, точек %d, опорный %d", d.BucketNs, len(d.X), d.Freq.Ref)
	}
	for k := range d.X {
		if math.Abs(d.Max[0][k]-5) > 0.01 || math.Abs(d.Min[0][k]-5) > 0.01 {
			t.Fatalf("корзина %d: Ia [%v, %v]", k, d.Min[0][k], d.Max[0][k])
		}
	}
	if math.Abs(d.Freq.Mean-50) > 0.005 {
		t.Fatalf("частота по Ia %v", d.Freq.Mean)
	}
	if _, err := fx.res.RMS(ctx, RMSQuery{Stream: s, From: 1, To: 2, Grid: 55, Open: fx.open}); !errors.Is(err, ErrBadQuery) {
		t.Fatalf("сеть 55 Гц: %v", err)
	}
}

// TestRMSNoiseFrequency: у канала без сигнала (шум) периоды вне
// grid_frequency·(1 ± grid_frequency_tol) не засчитываются.
func TestRMSNoiseFrequency(t *testing.T) {
	t.Parallel()
	c := waveStream("MU1", 4000, wavePhase)
	c.Channels = 2
	c.Signal = func(ts float64, _ int) int32 {
		// Детерминированный «шум» ±5 единиц с периодом ~0,7 мс.
		return int32(math.Round(5 * math.Sin(ts*9000)))
	}
	fx := runSeries(t, svtest.Generate(c))
	s := fx.stream(t, "MU1", LANNone)
	d, err := fx.res.RMS(context.Background(), RMSQuery{
		Stream: s, From: sampleAt(100), To: sampleAt(3000), Ref: -1, Open: fx.open,
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Freq.Ref != 0 || len(d.Freq.Hz) != 0 || d.Freq.Rejected == 0 || !math.IsNaN(d.Freq.Mean) {
		t.Fatalf("частота %+v", d.Freq)
	}
}
