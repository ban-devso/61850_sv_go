package analysis

import (
	"context"
	"fmt"
	"math"
)

// RMS по скользящему окну в один период и частота сети по переходам через
// ноль [PLAN, этап 6] — развитие прототипа legacy/python/test_RMS.py
// [02, 2.6]. В отличие от прототипа окно не делит секунду на равные
// сегменты, а скользит по отсчётам: RMS отсчёта i — по P = частота
// отсчётов / частота сети последним отсчётам (включая i), если все они
// идут подряд (Continuous). Окно с разрывом или короче периода даёт «нет
// значения» (NaN, null в JSON), а не 0, как в прототипе [03].

// RMSQuery — запрос RMS и частоты.
type RMSQuery struct {
	Stream   int
	From, To int64 // To − From ≤ WaveMaxSpan
	Px       int
	Raw      bool
	// Grid — номинальная частота сети, Гц (50 или 60); 0 —
	// Config.GridFrequency.
	Grid int
	// Ref — опорный канал частоты; < 0 — Ua (канал 4) при 8 каналах,
	// иначе канал 0.
	Ref  int
	Open FileOpener
}

// RMSData — RMS каналов и частота сети на интервале.
type RMSData struct {
	Stream, Data int
	From, To     int64
	Rate, Grid   int
	// Window — отсчётов в окне (один период сети).
	Window   int
	Scaled   bool
	Channels []Channel
	// BucketNs, X, Min, Max — ряд RMS, как у Waveform (точка — отсчёт,
	// которым кончается окно, или корзина).
	BucketNs int64
	X        []int64
	Min, Max [][]float64
	// Mean — среднее RMS по полным окнам интервала, по каналам; NaN — нет
	// полного окна.
	Mean []float64
	Freq Frequency
}

// Frequency — частота сети по переходам опорного канала через ноль вверх.
type Frequency struct {
	Ref int // опорный канал
	// X — моменты переходов (конец периода), нс Unix по метке кадра; Hz —
	// частота по периоду, закончившемуся в X[i].
	X  []int64
	Hz []float64
	// Mean — число периодов, делённое на их общую длительность; Min, Max —
	// по периодам; NaN — нет ни одного периода.
	Mean, Min, Max float64
	// Rejected — периодов вне GridFrequency·(1 ± Config.GridFrequencyTol):
	// не засчитаны (шум канала без сигнала).
	Rejected int
}

// gridOf — частота сети запроса.
func (r *Result) gridOf(grid int) (int, error) {
	if grid == 0 {
		grid = r.cfg.GridFrequency
	}
	if grid != 50 && grid != 60 {
		return 0, fmt.Errorf("%w: частота сети %d Гц, допустимо 50 или 60", ErrBadQuery, grid)
	}
	return grid, nil
}

// refChannel — опорный канал: Ua при 8 каналах 9-2LE, иначе первый.
func refChannel(ref, channels int) (int, error) {
	switch {
	case ref < 0 && channels == channels92LE:
		return 4, nil
	case ref < 0:
		return 0, nil
	case ref >= channels:
		return 0, fmt.Errorf("%w: канала %d нет, у потока %d каналов", ErrBadQuery, ref, channels)
	}
	return ref, nil
}

// RMS считает RMS каналов по скользящему окну в период сети и частоту
// сети на [From, To].
func (r *Result) RMS(ctx context.Context, q RMSQuery) (*RMSData, error) {
	if err := checkSpan(q.From, q.To); err != nil {
		return nil, err
	}
	grid, err := r.gridOf(q.Grid)
	if err != nil {
		return nil, err
	}
	s, err := r.readSamples(ctx, q.Open, q.Stream, q.From, q.To)
	if err != nil {
		return nil, err
	}
	ref := 0
	if s.Channels > 0 {
		if ref, err = refChannel(q.Ref, s.Channels); err != nil {
			return nil, err
		}
	}
	scaled := s.Channels == channels92LE && !q.Raw
	d := &RMSData{
		Stream: q.Stream, Data: s.Data, From: q.From, To: q.To, Rate: s.Rate, Grid: grid,
		Window: max(int(math.Round(float64(s.Rate)/float64(grid))), 1),
		Scaled: scaled, Channels: channelsOf(s.Channels, scaled),
	}
	sc := scales(s.Channels, scaled)
	rms, end := slidingRMS(s, d.Window, sc)
	d.series(s, rms, end, normPx(q.Px))
	d.Freq = frequency(s, ref, r.cfg.ZeroCrossHysteresis,
		float64(grid)*(1-r.cfg.GridFrequencyTol), float64(grid)*(1+r.cfg.GridFrequencyTol))
	return d, nil
}

// slidingRMS — RMS по окну из w отсчётов подряд, заканчивающемуся
// отсчётом end[j], по каналам: rms[c][j].
func slidingRMS(s *SampleSet, w int, sc []float64) (rms [][]float64, end []int) {
	rms = make([][]float64, s.Channels)
	sum := make([]float64, s.Channels)
	run := 0 // отсчётов подряд, оканчивающихся на i
	for i := range s.TS {
		if !s.Continuous(i) || int(s.NCh[i]) < s.Channels {
			run = 0
			clear(sum)
		}
		if int(s.NCh[i]) < s.Channels {
			continue
		}
		run++
		for c := range s.Channels {
			v := float64(s.Value(i, c)) * sc[c]
			sum[c] += v * v
			if run > w {
				o := float64(s.Value(i-w, c)) * sc[c]
				sum[c] -= o * o
			}
		}
		if run < w {
			continue
		}
		if run%w == 0 {
			// Пересчёт суммы раз в окно: без накопления ошибки округления.
			for c := range s.Channels {
				sum[c] = 0
				for k := i - w + 1; k <= i; k++ {
					v := float64(s.Value(k, c)) * sc[c]
					sum[c] += v * v
				}
			}
		}
		end = append(end, i)
		for c := range s.Channels {
			rms[c] = append(rms[c], math.Sqrt(max(sum[c], 0)/float64(w)))
		}
	}
	return rms, end
}

// series заполняет ряд RMS: по окнам или, если окон больше px, min/max
// по корзинам; окна, которых нет (разрыв), — NaN.
func (d *RMSData) series(s *SampleSet, rms [][]float64, end []int, px int) {
	n := s.Channels
	d.Mean = make([]float64, n)
	for c := range n {
		d.Mean[c] = math.NaN()
		if len(end) > 0 {
			var sum float64
			for _, v := range rms[c] {
				sum += v
			}
			d.Mean[c] = sum / float64(len(end))
		}
	}
	d.Min, d.Max = make([][]float64, n), make([][]float64, n)
	if s.Len() <= px {
		// Точка на каждый отсчёт: без полного окна — NaN.
		j := 0
		for i := range s.TS {
			d.X = append(d.X, s.TS[i])
			has := j < len(end) && end[j] == i
			for c := range n {
				v := math.NaN()
				if has {
					v = rms[c][j]
				}
				d.Min[c] = append(d.Min[c], v)
				d.Max[c] = append(d.Max[c], v)
			}
			if has {
				j++
			}
		}
		return
	}
	d.BucketNs = (d.To - d.From + int64(px)) / int64(px)
	b := newBuckets(d.From, d.BucketNs, px, n)
	for j, i := range end {
		k := b.index(s.TS[i])
		for c := range n {
			b.add(k, c, rms[c][j])
		}
	}
	d.X, d.Min, d.Max = b.x, b.lo, b.hi
}

// frequency — частота по переходам канала ref через ноль вверх
// с линейной интерполяцией между отсчётами. Значения центрируются по
// среднему интервала; переход засчитывается после спуска ниже −h·пик.
// Период — только между переходами одного участка отсчётов подряд:
// внутри участка отсчёты равномерны (1/частота отсчётов по часам MU),
// поэтому длина периода — по дробным номерам отсчётов, без джиттера
// меток кадров. Периоды с частотой вне [lo, hi] не засчитываются.
func frequency(s *SampleSet, ref int, h, lo, hi float64) Frequency {
	f := Frequency{Ref: ref, Mean: math.NaN(), Min: math.NaN(), Max: math.NaN()}
	if s.Channels == 0 || s.Len() < 2 {
		return f
	}
	var mean float64
	for i := range s.TS {
		mean += float64(s.Value(i, ref))
	}
	mean /= float64(s.Len())
	var peak float64
	for i := range s.TS {
		peak = max(peak, math.Abs(float64(s.Value(i, ref))-mean))
	}
	if peak == 0 {
		return f
	}
	band := h * peak
	var (
		armed    bool
		prevX    float64 // дробный номер отсчёта предыдущего перехода
		hasPrev  bool
		totalPer float64
		periods  int
		runStart int
	)
	for i := range s.TS {
		v := float64(s.Value(i, ref)) - mean
		if int(s.NCh[i]) <= ref {
			armed, hasPrev = false, false
			continue
		}
		if !s.Continuous(i) {
			armed, hasPrev, runStart = false, false, i
		}
		if v < -band {
			armed = true
			continue
		}
		if !armed || v < 0 || i == runStart {
			continue
		}
		p := float64(s.Value(i-1, ref)) - mean
		frac := float64(i-1) + (-p)/(v-p) // p < 0 ≤ v
		armed = false
		per := (frac - prevX) / float64(s.Rate)
		hz := 1 / per
		switch {
		case !hasPrev:
		case hz < lo || hz > hi:
			f.Rejected++
		default:
			f.X = append(f.X, interpTS(s, frac))
			f.Hz = append(f.Hz, hz)
			totalPer += per
			periods++
			if periods == 1 {
				f.Min, f.Max = hz, hz
			}
			f.Min, f.Max = min(f.Min, hz), max(f.Max, hz)
		}
		prevX, hasPrev = frac, true
	}
	if periods > 0 {
		f.Mean = float64(periods) / totalPer
	}
	return f
}

// interpTS — время по метке кадра в дробном номере отсчёта x.
func interpTS(s *SampleSet, x float64) int64 {
	i := int(x)
	if i+1 >= s.Len() {
		return s.TS[i]
	}
	return s.TS[i] + int64(math.Round((x-float64(i))*float64(s.TS[i+1]-s.TS[i])))
}
