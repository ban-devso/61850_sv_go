package analysis

import (
	"context"
	"fmt"
	"math"
	"strconv"

	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Осциллограмма потока на интервале [PLAN, этап 6], [06, «Этап 6»].

// Channel — канал датасета в ответе.
type Channel struct {
	Index int    // номер в seqData с 0
	Name  string // Ia…Un для 8 каналов 9-2LE, иначе «канал N»
	// Unit — "A", "V" (масштаб 9-2LE) или "raw" (INT32 без масштаба).
	Unit string
	// Phase — "A", "B", "C", "N" для 8 каналов 9-2LE (цвет фазы в
	// интерфейсе), иначе "".
	Phase string
}

// Имена каналов датасета PhsMeas1 9-2LE [05, 2].
var names92LE = [8]string{"Ia", "Ib", "Ic", "In", "Ua", "Ub", "Uc", "Un"}

// channels92LE — число каналов датасета 9-2LE.
const channels92LE = 8

// channelsOf описывает n каналов; scaled — масштаб 9-2LE (только при
// n = 8 [02, 3.1 п. 8]).
func channelsOf(n int, scaled bool) []Channel {
	out := make([]Channel, n)
	for c := range out {
		out[c] = Channel{Index: c, Name: "канал " + strconv.Itoa(c+1), Unit: "raw"}
		if n == channels92LE {
			out[c].Name = names92LE[c]
			out[c].Phase = string("ABCN"[c%4])
			if scaled {
				out[c].Unit = "A"
				if c >= 4 {
					out[c].Unit = "V"
				}
			}
		}
	}
	return out
}

// scaleOf — множитель канала c: масштаб 9-2LE при scaled [05, 2], иначе 1.
func scaleOf(c int, scaled bool) float64 {
	if !scaled {
		return 1
	}
	var a decode.ASDU
	a.SeqData = make([]byte, channels92LE*decode.ChannelSize)
	a.SeqData[c*decode.ChannelSize+3] = 1 // значение 1
	v, _ := a.Scaled92LE(c)
	return v
}

// scales — множители каналов набора.
func scales(n int, scaled bool) []float64 {
	out := make([]float64, n)
	for c := range out {
		out[c] = scaleOf(c, scaled)
	}
	return out
}

// WaveQuery — запрос осциллограммы.
type WaveQuery struct {
	Stream   int
	From, To int64 // нс Unix, To − From ≤ WaveMaxSpan
	// Px — ширина графика: больше отсчётов — прореживание min/max.
	Px int
	// Raw — не применять масштаб 9-2LE и для 8 каналов.
	Raw  bool
	Open FileOpener
}

// Waveform — осциллограмма. Значения NaN — нет значения (null в JSON).
type Waveform struct {
	Stream, Data int
	From, To     int64
	Rate, NoASDU int
	Scaled       bool
	Channels     []Channel
	// Samples — отсчётов на интервале.
	Samples int
	// BucketNs — ширина точки при прореживании; 0 — точка = отсчёт.
	BucketNs int64
	// X — время отсчёта по метке кадра или начало корзины, нс Unix.
	X []int64
	// Min, Max — по каналам (Min[c][i]); у отсчётов Min == Max.
	Min, Max [][]float64
	// Quality — признаки quality точки (SeriesQ*), −1 — нет значения.
	Quality []int16
	// Для отсчётов (BucketNs = 0): SmpCnt (−1 — разрыв) и Frame (0 —
	// разрыв) — номер кадра в файле.
	SmpCnt []int32
	Frame  []uint64
}

// checkSpan проверяет интервал запроса.
func checkSpan(from, to int64) error {
	switch {
	case from > to:
		return ErrBadRange
	case to-from > int64(WaveMaxSpan):
		return fmt.Errorf("%w: %.3f с, не больше %v — уменьшите интервал", ErrSpanTooLong,
			float64(to-from)/1e9, WaveMaxSpan)
	}
	return nil
}

// normPx — ширина графика: 0 — SeriesPxDefault, не больше SeriesPxMax.
func normPx(px int) int {
	switch {
	case px <= 0:
		return SeriesPxDefault
	case px > SeriesPxMax:
		return SeriesPxMax
	}
	return px
}

// Waveform строит осциллограмму всех каналов потока на [From, To].
func (r *Result) Waveform(ctx context.Context, q WaveQuery) (*Waveform, error) {
	if err := checkSpan(q.From, q.To); err != nil {
		return nil, err
	}
	s, err := r.readSamples(ctx, q.Open, q.Stream, q.From, q.To)
	if err != nil {
		return nil, err
	}
	scaled := s.Channels == channels92LE && !q.Raw
	w := &Waveform{
		Stream: q.Stream, Data: s.Data, From: q.From, To: q.To,
		Rate: s.Rate, NoASDU: r.Streams[s.Data].NoASDU, Scaled: scaled,
		Channels: channelsOf(s.Channels, scaled), Samples: s.Len(),
	}
	sc := scales(s.Channels, scaled)
	value := func(i, c int) float64 {
		if c >= int(s.NCh[i]) {
			return math.NaN()
		}
		return float64(s.Value(i, c)) * sc[c]
	}
	px := normPx(q.Px)
	w.Min, w.Max = make([][]float64, s.Channels), make([][]float64, s.Channels)
	if s.Len() <= px {
		w.samples(s, value)
		return w, nil
	}
	w.BucketNs = (q.To - q.From + int64(px)) / int64(px) // ⌈(to − from + 1)/px⌉
	b := newBuckets(q.From, w.BucketNs, px, s.Channels)
	for i := range s.TS {
		k := b.index(s.TS[i])
		for c := range s.Channels {
			b.add(k, c, value(i, c))
		}
		b.quality(k, s.Q[i])
	}
	w.X, w.Min, w.Max, w.Quality = b.x, b.lo, b.hi, b.q
	return w, nil
}

// samples заполняет точки по отсчётам; на разрыве (Continuous = false)
// вставляется точка без значений — линия графика прерывается.
func (w *Waveform) samples(s *SampleSet, value func(i, c int) float64) {
	nan := math.NaN()
	for i := range s.TS {
		if i > 0 && !s.Continuous(i) {
			w.X = append(w.X, gapX(s.TS[i-1], s.TS[i], s.periodNs()))
			for c := range s.Channels {
				w.Min[c] = append(w.Min[c], nan)
				w.Max[c] = append(w.Max[c], nan)
			}
			w.Quality = append(w.Quality, -1)
			w.SmpCnt = append(w.SmpCnt, -1)
			w.Frame = append(w.Frame, 0)
		}
		w.X = append(w.X, s.TS[i])
		for c := range s.Channels {
			v := value(i, c)
			w.Min[c] = append(w.Min[c], v)
			w.Max[c] = append(w.Max[c], v)
		}
		w.Quality = append(w.Quality, int16(s.Q[i]))
		w.SmpCnt = append(w.SmpCnt, int32(s.Cnt[i]))
		w.Frame = append(w.Frame, s.Frame[i])
	}
}

// gapX — x точки разрыва между отсчётами с метками prev и next: через
// период после prev, но не дальше середины (дубль, пропуск smpCnt без
// паузы) — x не убывает.
func gapX(prev, next int64, per float64) int64 {
	if next <= prev {
		return prev
	}
	return prev + min(int64(per), (next-prev)/2)
}

// buckets — прореживание min/max по корзинам времени.
type buckets struct {
	from, width int64
	x           []int64
	lo, hi      [][]float64
	q           []int16
}

func newBuckets(from, width int64, n, channels int) *buckets {
	b := &buckets{from: from, width: width, x: make([]int64, n), q: make([]int16, n)}
	for k := range b.x {
		b.x[k] = from + int64(k)*width
		b.q[k] = -1
	}
	b.lo, b.hi = make([][]float64, channels), make([][]float64, channels)
	for c := range channels {
		b.lo[c], b.hi[c] = make([]float64, n), make([]float64, n)
		for k := range n {
			b.lo[c][k], b.hi[c][k] = math.NaN(), math.NaN()
		}
	}
	return b
}

// index — корзина метки ts (крайние — в первую и последнюю).
func (b *buckets) index(ts int64) int {
	return min(max(int((ts-b.from)/b.width), 0), len(b.x)-1)
}

// add учитывает значение v канала c в корзине k (NaN пропускается).
func (b *buckets) add(k, c int, v float64) {
	if math.IsNaN(v) {
		return
	}
	lo, hi := &b.lo[c][k], &b.hi[c][k]
	if math.IsNaN(*lo) {
		*lo, *hi = v, v
		return
	}
	*lo, *hi = min(*lo, v), max(*hi, v)
}

// quality объединяет признаки quality корзины k.
func (b *buckets) quality(k int, q uint8) {
	b.q[k] = max(b.q[k], 0) | int16(q)
}
