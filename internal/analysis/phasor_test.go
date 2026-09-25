package analysis

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// twoMU — два MU с одним сигналом: второй с поправками mod.
func twoMU(t *testing.T, mod func(c *svtest.StreamConfig) []svtest.Defect) (*seriesFixture, int, int) {
	t.Helper()
	c1 := waveStream("MU1", 8000, wavePhase)
	c2 := waveStream("MU2", 8000, wavePhase)
	c2.Src = svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xB9}
	defects := mod(&c2)
	fx := runSeries(t, svtest.Mix(svtest.Generate(c1), svtest.Generate(c2, defects...)))
	return fx, fx.stream(t, "MU1", LANNone), fx.stream(t, "MU2", LANNone)
}

// angleNear сравнивает углы по модулю 360°.
func angleNear(got, want, tol float64) bool {
	return math.Abs(wrapDeg(got-want)) <= tol
}

func TestPhasorsOneStream(t *testing.T) {
	t.Parallel()
	fx := runSeries(t, svtest.Generate(waveStream("MU1", 8000, wavePhase)))
	s := fx.stream(t, "MU1", LANNone)
	for _, periods := range []int{1, 5} {
		p, err := fx.res.Phasors(context.Background(), PhasorQuery{
			Streams: []int{s}, At: sampleAt(4321) + 37_000, Periods: periods,
			Ref: ChannelRef{Stream: -1, Channel: -1}, Open: fx.open,
		})
		if err != nil {
			t.Fatal(err)
		}
		ps := p.Streams[0]
		if ps.Error != "" || ps.Samples != 80*periods || p.Ref != (ChannelRef{Stream: s, Channel: 4}) || len(p.Warnings) != 0 {
			t.Fatalf("окно %d: %+v, опорный %+v, %v", periods, ps, p.Ref, p.Warnings)
		}
		want := []float64{-30, -150, 90, 0, 0, -120, 120, 0}
		for c, a := range want {
			mag := 5.0
			if c >= 4 {
				mag = 100
			}
			if c == 3 || c == 7 {
				if ps.Mag[c] > 0.01 {
					t.Fatalf("нейтраль %d: %v", c, ps.Mag[c])
				}
				continue
			}
			if math.Abs(ps.Mag[c]-mag) > mag*1e-4 || !angleNear(ps.Angle[c], a, 0.01) {
				t.Fatalf("окно %d канал %d: %v ∠%v°, ожидается %v ∠%v°", periods, c, ps.Mag[c], ps.Angle[c], mag, a)
			}
		}
	}
}

// TestPhasorsSmpCntShift: второй MU метит отсчёты smpCnt на 2 больше
// (φ меньше на 500 мкс, как у AMU6/AMU9 [05, 11.5]): по smpCnt его углы
// отстают на 9° при 50 Гц, по меткам кадров — совпадают.
func TestPhasorsSmpCntShift(t *testing.T) {
	t.Parallel()
	fx, s1, s2 := twoMU(t, func(*svtest.StreamConfig) []svtest.Defect {
		return []svtest.Defect{{Kind: svtest.DefectSmpCntBack, At: 0, N: -2}}
	})
	for _, tt := range []struct {
		basis PhasorBasis
		want  float64
	}{{BasisSmpCnt, -9}, {BasisFrame, 0}} {
		p, err := fx.res.Phasors(context.Background(), PhasorQuery{
			Streams: []int{s1, s2}, At: sampleAt(5000), Basis: tt.basis,
			Ref: ChannelRef{Stream: -1, Channel: -1}, Open: fx.open,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, ps := range p.Streams {
			if ps.Error != "" || !ps.Synced {
				t.Fatalf("%v: %+v", tt.basis, ps)
			}
		}
		b := p.Streams[1]
		for c, base := range []float64{-30, -150, 90} {
			if !angleNear(b.Angle[c], base+tt.want, 0.01) || !angleNear(b.Angle[c+4], base+30+tt.want, 0.01) {
				t.Fatalf("%v канал %d: I %v°, U %v°", tt.basis, c, b.Angle[c], b.Angle[c+4])
			}
		}
		if (tt.basis == BasisFrame) != (len(p.Warnings) == 1) {
			t.Fatalf("%v: предупреждения %v", tt.basis, p.Warnings)
		}
	}
}

// TestPhasorsWarnings: несинхронный MU — предупреждение; разрыв в окне —
// ошибка потока; опорный канал второго потока.
func TestPhasorsWarnings(t *testing.T) {
	t.Parallel()
	fx, s1, s2 := twoMU(t, func(c *svtest.StreamConfig) []svtest.Defect {
		c.SmpSynch = 0
		return []svtest.Defect{{Kind: svtest.DefectPause, At: 3000, Dur: time.Second}}
	})
	ctx := context.Background()
	p, err := fx.res.Phasors(ctx, PhasorQuery{
		Streams: []int{s1, s2}, At: sampleAt(7000), Ref: ChannelRef{Stream: s2, Channel: 0}, Open: fx.open,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) != 1 || p.Ref != (ChannelRef{Stream: s2, Channel: 0}) {
		t.Fatalf("предупреждения %v, опорный %+v", p.Warnings, p.Ref)
	}
	if !angleNear(p.Streams[1].Angle[0], 0, 1e-9) || !angleNear(p.Streams[0].Angle[4], 30, 0.01) {
		t.Fatalf("углы %v %v", p.Streams[1].Angle, p.Streams[0].Angle)
	}
	// Окно на секундной паузе MU2 (кадр 3000 — момент 0,75 с).
	p, err = fx.res.Phasors(ctx, PhasorQuery{
		Streams: []int{s1, s2}, At: sampleAt(3000) - 10*msNs, Basis: BasisFrame,
		Ref: ChannelRef{Stream: -1, Channel: -1}, Open: fx.open,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Streams[0].Error != "" || p.Streams[1].Error == "" || !math.IsNaN(p.Streams[1].Mag[0]) {
		t.Fatalf("ошибки %q %q", p.Streams[0].Error, p.Streams[1].Error)
	}
	for _, q := range []PhasorQuery{
		{Streams: []int{s1}, Periods: 51},
		{Streams: nil},
		{Streams: []int{s1}, Ref: ChannelRef{Stream: s2}},
		{Streams: []int{s1}, Ref: ChannelRef{Stream: -1, Channel: 8}},
	} {
		q.Open = fx.open
		q.At = sampleAt(5000)
		if _, err := fx.res.Phasors(ctx, q); !errors.Is(err, ErrBadQuery) {
			t.Errorf("%+v: %v", q, err)
		}
	}
}
