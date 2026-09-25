package analysis

import (
	"context"
	"fmt"
	"math"
)

// Сравнение двух потоков — основного и резервного MU [PLAN, этап 6].
//
// Отсчёты выравниваются по номеру отсчёта от эпохи по smpCnt: S·частота +
// smpCnt, S — секунда по smpCnt (samples.go). У синхронных MU (smpSynch ≠ 0)
// smpCnt = 0 приходится на 1PPS, поэтому один номер у обоих потоков —
// одно и то же мгновение измерения. Для пары считаются разность значений
// b − a по каналам и задержка кадра b относительно a (разность времён по
// меткам кадров). Отсчёты без пары учитываются отдельно.

// CompareQuery — запрос сравнения потоков A и B.
type CompareQuery struct {
	A, B     int
	From, To int64 // To − From ≤ WaveMaxSpan
	Px       int
	Raw      bool
	Open     FileOpener
}

// Stats — статистика величины: среднее, СКО, min, max; NaN — нет данных.
type Stats struct {
	N                   int
	Mean, Std, Min, Max float64
}

// statsAcc накапливает Stats.
type statsAcc struct {
	n             int
	sum, sq, l, h float64
}

func (a *statsAcc) add(v float64) {
	if a.n == 0 {
		a.l, a.h = v, v
	}
	a.n++
	a.sum += v
	a.sq += v * v
	a.l, a.h = min(a.l, v), max(a.h, v)
}

func (a *statsAcc) stats() Stats {
	if a.n == 0 {
		nan := math.NaN()
		return Stats{Mean: nan, Std: nan, Min: nan, Max: nan}
	}
	m := a.sum / float64(a.n)
	return Stats{N: a.n, Mean: m, Std: math.Sqrt(max(a.sq/float64(a.n)-m*m, 0)), Min: a.l, Max: a.h}
}

// ChannelDiff — разность b − a канала по парам отсчётов.
type ChannelDiff struct {
	// MaxAbs — наибольший модуль разности, RMS — действующее значение
	// разности, RMSA — действующее значение канала a (для относительной
	// оценки); NaN — нет пар.
	MaxAbs, RMS, RMSA float64
}

// Comparison — результат сравнения.
type Comparison struct {
	A, B, DataA, DataB int
	From, To           int64
	Rate               int
	Scaled             bool
	// Channels — общие каналы (наименьшее число каналов потоков).
	Channels []Channel
	// Pairs — пар отсчётов; OnlyA, OnlyB — отсчётов без пары;
	// Unpaired — доля отсчётов без пары от всех отсчётов обоих потоков.
	Pairs, OnlyA, OnlyB int
	Unpaired            float64
	// DelayUs — задержка кадра b относительно a по парам, мкс.
	DelayUs Stats
	Diff    []ChannelDiff
	// BucketNs, X, Min, Max — ряд разности b − a (как Waveform; X — время
	// отсчёта a по метке кадра).
	BucketNs int64
	X        []int64
	Min, Max [][]float64
	Warnings []string
}

// Compare сравнивает потоки A и B на [From, To].
func (r *Result) Compare(ctx context.Context, q CompareQuery) (*Comparison, error) {
	if err := checkSpan(q.From, q.To); err != nil {
		return nil, err
	}
	if q.A == q.B {
		return nil, fmt.Errorf("%w: сравнивается поток сам с собой", ErrBadQuery)
	}
	sa, err := r.readSamples(ctx, q.Open, q.A, q.From, q.To)
	if err != nil {
		return nil, err
	}
	sb, err := r.readSamples(ctx, q.Open, q.B, q.From, q.To)
	if err != nil {
		return nil, err
	}
	if sa.Rate != sb.Rate {
		return nil, fmt.Errorf("%w: разная частота потоков: %d и %d отсч./с", ErrBadQuery, sa.Rate, sb.Rate)
	}
	nch := min(sa.Channels, sb.Channels)
	scaled := sa.Channels == channels92LE && sb.Channels == channels92LE && !q.Raw
	c := &Comparison{
		A: q.A, B: q.B, DataA: sa.Data, DataB: sb.Data, From: q.From, To: q.To,
		Rate: sa.Rate, Scaled: scaled, Channels: channelsOf(nch, scaled),
	}
	if sa.Channels != sb.Channels {
		c.Warnings = append(c.Warnings, fmt.Sprintf(
			"разное число каналов: %d и %d, сравниваются первые %d без масштаба", sa.Channels, sb.Channels, nch,
		))
	}
	for _, s := range []*SampleSet{sa, sb} {
		for i := range s.Sync {
			if s.Sync[i] == 0 {
				c.Warnings = append(c.Warnings, fmt.Sprintf(
					"поток %d не синхронизирован (smpSynch = 0): выравнивание по smpCnt условно", s.Stream,
				))
				break
			}
		}
	}
	pa, pb := c.pair(sa, sb)
	c.fill(sa, sb, pa, pb, normPx(q.Px))
	return c, nil
}

// pair находит пары: pa[k], pb[k] — индексы отсчётов пары k по
// возрастанию времени a.
func (c *Comparison) pair(sa, sb *SampleSet) (pa, pb []int) {
	byAbs := make(map[int64]int, sb.Len())
	for i := range sb.TS {
		if n, ok := sb.Abs(i); ok {
			if _, dup := byAbs[n]; !dup {
				byAbs[n] = i
			}
		}
	}
	used := make([]bool, sb.Len())
	for i := range sa.TS {
		n, ok := sa.Abs(i)
		if !ok {
			continue
		}
		j, ok := byAbs[n]
		if !ok || used[j] {
			continue
		}
		used[j] = true
		pa, pb = append(pa, i), append(pb, j)
	}
	c.Pairs = len(pa)
	c.OnlyA, c.OnlyB = sa.Len()-c.Pairs, sb.Len()-c.Pairs
	if total := sa.Len() + sb.Len(); total > 0 {
		c.Unpaired = float64(c.OnlyA+c.OnlyB) / float64(total)
	}
	return pa, pb
}

// fill считает задержку, разности и ряд разности.
func (c *Comparison) fill(sa, sb *SampleSet, pa, pb []int, px int) {
	n := len(c.Channels)
	sc := scales(n, c.Scaled)
	var delay statsAcc
	diff := make([][]float64, n)
	sq, sqa, mx := make([]float64, n), make([]float64, n), make([]float64, n)
	for k := range pa {
		i, j := pa[k], pb[k]
		delay.add(float64(sb.FrameTS[j]-sa.FrameTS[i]) / 1e3)
		for ch := range n {
			d := math.NaN()
			if ch < int(sa.NCh[i]) && ch < int(sb.NCh[j]) {
				va := float64(sa.Value(i, ch)) * sc[ch]
				d = float64(int64(sb.Value(j, ch))-int64(sa.Value(i, ch))) * sc[ch]
				sq[ch] += d * d
				sqa[ch] += va * va
				mx[ch] = max(mx[ch], math.Abs(d))
			}
			diff[ch] = append(diff[ch], d)
		}
	}
	c.DelayUs = delay.stats()
	c.Diff = make([]ChannelDiff, n)
	for ch := range n {
		c.Diff[ch] = ChannelDiff{MaxAbs: math.NaN(), RMS: math.NaN(), RMSA: math.NaN()}
		if len(pa) > 0 {
			c.Diff[ch] = ChannelDiff{
				MaxAbs: mx[ch],
				RMS:    math.Sqrt(sq[ch] / float64(len(pa))),
				RMSA:   math.Sqrt(sqa[ch] / float64(len(pa))),
			}
		}
	}
	c.Min, c.Max = make([][]float64, n), make([][]float64, n)
	if len(pa) <= px {
		for k, i := range pa {
			if k > 0 && (pa[k-1] != i-1 || !sa.Continuous(i)) {
				// Разрыв пар: точка без значений.
				c.X = append(c.X, gapX(sa.TS[pa[k-1]], sa.TS[i], sa.periodNs()))
				for ch := range n {
					c.Min[ch] = append(c.Min[ch], math.NaN())
					c.Max[ch] = append(c.Max[ch], math.NaN())
				}
			}
			c.X = append(c.X, sa.TS[i])
			for ch := range n {
				c.Min[ch] = append(c.Min[ch], diff[ch][k])
				c.Max[ch] = append(c.Max[ch], diff[ch][k])
			}
		}
		return
	}
	c.BucketNs = (c.To - c.From + int64(px)) / int64(px)
	b := newBuckets(c.From, c.BucketNs, px, n)
	for k, i := range pa {
		idx := b.index(sa.TS[i])
		for ch := range n {
			b.add(idx, ch, diff[ch][k])
		}
	}
	c.X, c.Min, c.Max = b.x, b.lo, b.hi
}
