package analysis

import (
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Метрики группы «время»: статистика интервалов по гистограмме
// с фиксированными корзинами [PLAN 2.6], паузы [02, 3.5], [05, 12.4].

// histTol — допуск квантили гистограммы: половина ширины корзины.
func histTol(v int64) int64 { return v/(2*histSub) + 1 }

func TestDtHist(t *testing.T) {
	var h dtHist
	// 1…1000 мкс по 1 мкс: p50 ≈ 500 мкс, p99 ≈ 990 мкс.
	for us := int64(1); us <= 1000; us++ {
		h.add(us * 1000)
	}
	if h.n != 1000 || h.min != 1000 || h.max != 1_000_000 {
		t.Fatalf("n %d, min %d, max %d", h.n, h.min, h.max)
	}
	for _, c := range []struct {
		q    float64
		want int64
	}{{0.5, 500_000}, {0.99, 990_000}, {0, 1000}, {1, 1_000_000}} {
		if got := h.quantile(c.q); absInt64(got-c.want) > histTol(c.want) {
			t.Errorf("квантиль %.2f = %d, ожидается %d ± %d", c.q, got, c.want, histTol(c.want))
		}
	}
	var n uint64
	prevHi := int64(0)
	for _, b := range h.bins() {
		if b.Lo < prevHi || b.Hi <= b.Lo || b.N == 0 {
			t.Fatalf("корзина %+v после %d", b, prevHi)
		}
		prevHi = b.Hi
		n += b.N
	}
	if n != h.n {
		t.Errorf("сумма корзин %d, ожидается %d", n, h.n)
	}

	// Индекс корзины монотонен и непрерывен, крайние значения не выходят
	// за массив.
	prev := -1
	for v := int64(0); v < 1<<20; v++ {
		i := histIndex(v)
		if i != prev && i != prev+1 {
			t.Fatalf("индекс %d после %d на %d", i, prev, v)
		}
		if lo, hi := histBounds(i); v < lo || v >= hi {
			t.Fatalf("значение %d вне корзины %d [%d, %d)", v, i, lo, hi)
		}
		prev = i
	}
	if i := histIndex(1 << 62); i != histBins-1 {
		t.Errorf("индекс переполнения %d, ожидается %d", i, histBins-1)
	}
}

func TestTimingMetrics(t *testing.T) {
	pause := func(at int, d time.Duration) svtest.Defect {
		return svtest.Defect{Kind: svtest.DefectPause, At: at, Dur: d}
	}
	jit := rateStream(4800, 2, 0, 24000)
	jit.Jitter, jit.Seed = 170*time.Microsecond, 3

	tests := []struct {
		name                    string
		pkts                    []svtest.Packet
		intervals               uint64
		min, max, p50           int64
		pauses, whole           uint64
		pauseTime               int64
		checkMinMax, checkP50Ok bool
	}{
		{
			name:      "чистый 4000/1",
			pkts:      svtest.Generate(lreStream(12000)),
			intervals: 11999, min: 250_000, max: 250_000, p50: 250_000,
			checkMinMax: true, checkP50Ok: true,
		},
		{
			name: "паузы 1 с и 2 с",
			pkts: svtest.Generate(lreStream(12000),
				pause(4000, time.Second), pause(8000, 2*time.Second)),
			intervals: 11997, min: 250_000, max: 250_000, p50: 250_000,
			pauses: 2, whole: 2, pauseTime: 3_000_000_000,
			checkMinMax: true, checkP50Ok: true,
		},
		{
			name: "потеря 10 кадров",
			pkts: svtest.Generate(lreStream(12000),
				svtest.Defect{Kind: svtest.DefectLoss, At: 6000, N: 10}),
			intervals: 11988, min: 250_000, max: 250_000, p50: 250_000,
			pauses: 1, pauseTime: 2_500_000,
			checkMinMax: true, checkP50Ok: true,
		},
		{
			name:      "4800/2 с джиттером ±170 мкс",
			pkts:      svtest.Generate(jit),
			intervals: 23999, p50: 416_667,
			checkP50Ok: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts)
			m := &res.Streams[0].Timing
			if m.Intervals != tt.intervals || m.Pauses != tt.pauses || m.WholeSecondPauses != tt.whole ||
				m.PauseTime != tt.pauseTime || m.NegativeDt != 0 {
				t.Errorf("метрики %+v", *m)
			}
			if tt.checkMinMax && (m.DtMin != tt.min || m.DtMax != tt.max) {
				t.Errorf("min %d, max %d; ожидается %d и %d", m.DtMin, m.DtMax, tt.min, tt.max)
			}
			// При джиттере медиана — в пределах 2 % от номинала.
			tol := histTol(tt.p50)
			if !tt.checkMinMax {
				tol = tt.p50 / 50
			}
			if tt.checkP50Ok && absInt64(m.DtP50-tt.p50) > tol {
				t.Errorf("p50 %d, ожидается %d ± %d", m.DtP50, tt.p50, tol)
			}
			if m.DtMin > m.DtP50 || m.DtP50 > m.DtP99 || m.DtP99 > m.DtMax {
				t.Errorf("порядок min ≤ p50 ≤ p99 ≤ max нарушен: %+v", *m)
			}
			var n uint64
			for _, b := range m.Histogram {
				n += b.N
			}
			if n != m.Intervals {
				t.Errorf("сумма корзин %d, интервалов %d", n, m.Intervals)
			}
		})
	}
}
