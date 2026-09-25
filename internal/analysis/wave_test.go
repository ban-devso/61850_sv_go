package analysis

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Тесты осциллограммы, RMS, векторов и сравнения потоков на синтетике
// с трёхфазной системой 50 Гц (svtest.ThreePhase).

// wavePhase — система по умолчанию: 5 А, 100 В, ток отстаёт на 30°.
var wavePhase = svtest.ThreePhase{I: 5, U: 100, IAngle: -30}

// waveStream — поток 4000 отсч./с без PRP с сигналом p.
func waveStream(svID string, frames int, p svtest.ThreePhase) svtest.StreamConfig {
	c := svtest.StreamLE(svID, frames)
	c.PRP = nil
	c.Signal = p.Signal()
	return c
}

// sampleAt — момент отсчёта с номером k потока без задержки (4000 Гц).
func sampleAt(k int) int64 { return svtest.Epoch + int64(k)*250_000 }

func TestWaveformSamples(t *testing.T) {
	t.Parallel()
	c := waveStream("MU1", 8000, wavePhase)
	fx := runSeries(t, svtest.Generate(c))
	s := fx.stream(t, "MU1", LANNone)
	from, to := sampleAt(4000), sampleAt(4099)
	w, err := fx.res.Waveform(context.Background(), WaveQuery{Stream: s, From: from, To: to, Px: 1000, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	if !w.Scaled || w.BucketNs != 0 || w.Samples != 100 || len(w.X) != 100 {
		t.Fatalf("масштаб %v, корзина %d, отсчётов %d, точек %d", w.Scaled, w.BucketNs, w.Samples, len(w.X))
	}
	wantNames := []string{"Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"}
	for i, ch := range w.Channels {
		unit := "A"
		if i >= 4 {
			unit = "V"
		}
		if ch.Name != wantNames[i] || ch.Unit != unit || ch.Phase != string("ABCN"[i%4]) {
			t.Fatalf("канал %d: %+v", i, ch)
		}
	}
	sig := wavePhase.Signal()
	for k, x := range w.X {
		if x != sampleAt(4000+k) || w.SmpCnt[k] != int32(k) { //nolint:gosec // мало
			t.Fatalf("отсчёт %d: x %d, smpCnt %d", k, x, w.SmpCnt[k])
		}
		ts := float64(4000+k) / 4000
		for ch, unit := range []float64{0.001, 0.001, 0.001, 0.001, 0.01, 0.01, 0.01, 0.01} {
			want := float64(sig(ts, ch)) * unit
			if got := w.Min[ch][k]; math.Abs(got-want) > 1e-9 || w.Max[ch][k] != got {
				t.Fatalf("отсчёт %d канал %d: %v, ожидается %v", k, ch, got, want)
			}
		}
	}
}

// TestWaveformNoASDU: время ASDU k из n — метка кадра − (n − 1 − k)/частота.
func TestWaveformNoASDU(t *testing.T) {
	t.Parallel()
	c := waveStream("MU1", 2000, wavePhase)
	c.NoASDU = 2
	c.Delay = 100 * time.Microsecond
	fx := runSeries(t, svtest.Generate(c))
	s := fx.stream(t, "MU1", LANNone)
	from := sampleAt(1000) + 100_000
	w, err := fx.res.Waveform(context.Background(), WaveQuery{Stream: s, From: from, To: from + 9*250_000, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.X) != 10 {
		t.Fatalf("точек %d", len(w.X))
	}
	for k, x := range w.X {
		if x != from+int64(k)*250_000 || int(w.SmpCnt[k]) != 1000+k {
			t.Fatalf("отсчёт %d: x %d (−%d), smpCnt %d", k, x, x-from, w.SmpCnt[k])
		}
	}
	if w.Frame[0] == w.Frame[1] == (w.Frame[1] == w.Frame[2]) {
		t.Fatalf("кадры отсчётов %v", w.Frame[:3])
	}
}

// TestWaveformDecimate: больше отсчётов, чем px, — min/max по корзинам.
func TestWaveformDecimate(t *testing.T) {
	t.Parallel()
	c := waveStream("MU1", 8000, wavePhase)
	fx := runSeries(t, svtest.Generate(c, svtest.Defect{Kind: svtest.DefectQuality, At: 5000, N: 2, Value: 0x0800}))
	s := fx.stream(t, "MU1", LANNone)
	from, to := sampleAt(4000), sampleAt(4000)+500_000_000-1
	w, err := fx.res.Waveform(context.Background(), WaveQuery{Stream: s, From: from, To: to, Px: 100, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	if w.BucketNs != 5_000_000 || len(w.X) != 100 || w.Samples != 2000 || w.SmpCnt != nil {
		t.Fatalf("корзина %d, точек %d, отсчётов %d", w.BucketNs, len(w.X), w.Samples)
	}
	amp := math.Sqrt2 * 100
	for k := range w.X {
		// 5 мс — четверть периода: размах корзины Ua — не меньше амплитуды.
		if w.Max[4][k]-w.Min[4][k] < amp*0.9 || w.Max[4][k] > amp+0.01 || w.Min[4][k] < -amp-0.01 {
			t.Fatalf("корзина %d: Ua [%v, %v]", k, w.Min[4][k], w.Max[4][k])
		}
		wantQ := int16(0)
		if w.X[k] >= sampleAt(5000) {
			wantQ = int16(SeriesQTest)
		}
		if w.Quality[k] != wantQ {
			t.Fatalf("корзина %d: quality %d, ожидается %d", k, w.Quality[k], wantQ)
		}
	}
}

// TestWaveformRawAndGap: 4 канала — без масштаба; секундная пауза при
// непрерывном smpCnt разрывает линию точкой без значений.
func TestWaveformRawAndGap(t *testing.T) {
	t.Parallel()
	c := waveStream("MU1", 6000, wavePhase)
	c.Channels = 4
	fx := runSeries(t, svtest.Generate(c, svtest.Defect{Kind: svtest.DefectPause, At: 3000, Dur: time.Second}))
	s := fx.stream(t, "MU1", LANNone)
	from, to := sampleAt(2990), sampleAt(4000+3009)
	w, err := fx.res.Waveform(context.Background(), WaveQuery{Stream: s, From: from, To: to, Px: 4000, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	if w.Scaled || len(w.Channels) != 4 || w.Channels[0].Name != "канал 1" || w.Channels[3].Unit != "raw" ||
		w.Channels[0].Phase != "" {
		t.Fatalf("каналы %+v", w.Channels)
	}
	if w.Samples != 20 || len(w.X) != 21 {
		t.Fatalf("отсчётов %d, точек %d", w.Samples, len(w.X))
	}
	if !math.IsNaN(w.Min[0][10]) || w.SmpCnt[10] != -1 || w.Quality[10] != -1 || w.Frame[10] != 0 {
		t.Fatalf("точка разрыва: %v %d %d", w.Min[0][10], w.SmpCnt[10], w.Quality[10])
	}
	if got, want := w.Min[0][0], float64(wavePhase.Signal()(2990.0/4000, 0)); got != want {
		t.Fatalf("сырое значение %v, ожидается %v", got, want)
	}
}

// TestWaveformDuplicateGap: дубль кадра через 27 мкс — разрыв, x точки
// разрыва между отсчётами, ось x не убывает.
func TestWaveformDuplicateGap(t *testing.T) {
	t.Parallel()
	fx := runSeries(t, svtest.Generate(waveStream("MU1", 400, wavePhase),
		svtest.Defect{Kind: svtest.DefectDuplicate, At: 200}))
	s := fx.stream(t, "MU1", LANNone)
	w, err := fx.res.Waveform(context.Background(), WaveQuery{Stream: s, From: sampleAt(190), To: sampleAt(210), Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	if w.Samples != 22 || len(w.X) != 23 {
		t.Fatalf("отсчётов %d, точек %d", w.Samples, len(w.X))
	}
	for k := 1; k < len(w.X); k++ {
		if w.X[k] < w.X[k-1] {
			t.Fatalf("x убывает в точке %d: %d < %d", k, w.X[k], w.X[k-1])
		}
	}
}

func TestWaveformErrors(t *testing.T) {
	t.Parallel()
	fx := runSeries(t, svtest.Generate(waveStream("MU1", 400, wavePhase)))
	s := fx.stream(t, "MU1", LANNone)
	ctx := context.Background()
	for _, tt := range []struct {
		name string
		q    WaveQuery
		want error
	}{
		{"длиннее 2 с", WaveQuery{Stream: s, From: 0, To: 2*secNs + 1, Open: fx.open}, ErrSpanTooLong},
		{"from > to", WaveQuery{Stream: s, From: 2, To: 1, Open: fx.open}, ErrBadRange},
		{"нет файла", WaveQuery{Stream: s, From: 1, To: 2}, ErrNoFile},
		{"нет потока", WaveQuery{Stream: 9, From: 1, To: 2, Open: fx.open}, ErrBadStream},
	} {
		if _, err := fx.res.Waveform(ctx, tt.q); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, ожидается %v", tt.name, err, tt.want)
		}
	}
}
