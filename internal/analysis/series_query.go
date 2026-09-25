package analysis

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
)

// Metric — метрика ряда [06, «Ряды»].
type Metric uint8

// Метрики рядов.
const (
	MetricDt    Metric = iota // интервал между кадрами, мкс
	MetricDev                 // отклонение smpCnt, отсчёты
	MetricPhase               // φ кадра, мкс со знаком
	MetricState               // smpSynch и наличие кадров LAN A/B
)

var metricNames = [...]string{"dt", "dev", "phase", "state"}

// String — имя метрики в API: "dt", "dev", "phase", "state".
func (m Metric) String() string {
	if int(m) < len(metricNames) {
		return metricNames[m]
	}
	return fmt.Sprintf("metric(%d)", m)
}

// ParseMetric разбирает имя метрики.
func ParseMetric(s string) (Metric, error) {
	for i, n := range metricNames {
		if s == n {
			return Metric(i), nil //nolint:gosec // индекс мал
		}
	}
	return 0, fmt.Errorf("неизвестная метрика %q (dt, dev, phase, state)", s)
}

// Пределы запроса ряда [06, «Ряды»].
const (
	SeriesPxDefault = 1000
	SeriesPxMax     = 4000
	// detailMaxFrames — предел кадров детального ряда; больше — ответ
	// по пирамиде (уровень 1 мс).
	detailMaxFrames = 200_000
)

// Ошибки запроса ряда.
var (
	// ErrNoSeries — анализ шёл без Options.Series.
	ErrNoSeries = errors.New("ряды не строились")
	// ErrBadStream — нет потока с таким индексом.
	ErrBadStream = errors.New("нет такого потока")
	// ErrBadRange — from > to.
	ErrBadRange = errors.New("начало интервала позже конца")
)

// SeriesQuery — запрос ряда потока.
type SeriesQuery struct {
	Stream int // индекс в Result.Streams
	Metric Metric
	// From, To — интервал, нс Unix; 0 — начало и конец потока.
	From, To int64
	// Px — ширина графика в точках: 0 — SeriesPxDefault, не больше
	// SeriesPxMax.
	Px int
	// Open открывает файл анализа для детального ряда; nil — только
	// пирамида (анализ загрузки).
	Open FileOpener
}

// SeriesData — ряд для графика. Точки идут с шагом LevelNs от
// floor(From / LevelNs)·LevelNs, пустые корзины — точки без значения;
// при LevelNs = 0 (детальный ряд) точка — кадр потока.
type SeriesData struct {
	Stream   int
	Metric   Metric
	LevelNs  int64
	From, To int64
	// X — начало корзины или метка кадра, нс Unix.
	X []int64
	// Min, Max — значения по корзине (dt и phase — мкс, dev — отсчёты);
	// Valid[i] = false — значения нет (null). Для MetricState пусты.
	Min, Max []float64
	Valid    []bool
	// Для MetricState: Sync — smpSynch последнего кадра корзины (0…3),
	// −1 — нет кадров; LanA, LanB — 1 были кадры этой LAN, 0 — не было,
	// −1 — поток без RCT (null).
	Sync, LanA, LanB []int8
	// Quality (MetricState) — признаки quality корзины или кадра (биты
	// SeriesQ*, объединение по ASDU и каналам), −1 — нет кадров.
	Quality []int16
	// Frame — номера кадров в файле (только детальный ряд).
	Frame []uint64
}

// HasSeries сообщает, строились ли ряды (Options.Series).
func (r *Result) HasSeries() bool { return r.series != nil }

// HasIndex сообщает, есть ли индекс смещений файла (Options.SeekIndex).
func (r *Result) HasIndex(file int) bool {
	return file >= 0 && file < len(r.index) && len(r.index[file]) > 0
}

// SeriesBytes — память пирамид рядов всех потоков, байт.
func (r *Result) SeriesBytes() int64 {
	var n int64
	for _, s := range r.series {
		n += s.Bytes()
	}
	return n
}

// Series отвечает на запрос ряда: уровень пирамиды выбирается так, чтобы
// точек на интервале было не больше Px (1 мс → 10 мс → 100 мс → 1 с, затем
// объединение корзин 1 с). Если на точку приходится меньше 1 мс, задан
// q.Open и поток не объединённый, ряд строится по кадрам файла (detail).
func (r *Result) Series(ctx context.Context, q SeriesQuery) (*SeriesData, error) {
	if r.series == nil {
		return nil, ErrNoSeries
	}
	if q.Stream < 0 || q.Stream >= len(r.Streams) {
		return nil, fmt.Errorf("%w: %d", ErrBadStream, q.Stream)
	}
	if q.Metric > MetricState {
		return nil, fmt.Errorf("неизвестная метрика %d", q.Metric)
	}
	m := &r.Streams[q.Stream]
	if q.From == 0 {
		q.From = m.FirstTS
	}
	if q.To == 0 {
		q.To = m.LastTS
	}
	if q.From > q.To {
		return nil, ErrBadRange
	}
	switch {
	case q.Px <= 0:
		q.Px = SeriesPxDefault
	case q.Px > SeriesPxMax:
		q.Px = SeriesPxMax
	}
	if q.Open != nil && m.Source.File != CombinedFile && q.To-q.From < int64(q.Px)*seriesBase &&
		r.HasIndex(m.Source.File) {
		d, err := r.detail(ctx, &q)
		if err == nil {
			return d, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Участок не перечитать (файл изменён, формат без индекса, слишком
		// много кадров) — ответ по пирамиде.
	}
	return r.pyramid(&q), nil
}

// pickLevel выбирает уровень и шаг точки: наименьший уровень, при котором
// точек не больше px, иначе объединение k корзин 1 с.
func pickLevel(from, to int64, px int) (lvl int, step int64) {
	points := func(step int64) int64 { return floorDiv(to, step) - floorDiv(from, step) + 1 }
	for lvl = range SeriesLevels {
		step = seriesLevelNs(lvl)
		if points(step) <= int64(px) {
			return lvl, step
		}
	}
	lvl = SeriesLevels - 1
	top := seriesLevelNs(lvl)
	k := (points(top) + int64(px) - 1) / int64(px)
	for points(top*k) > int64(px) {
		k++
	}
	return lvl, top * k
}

// seriesAcc — накопитель точки ряда.
type seriesAcc struct {
	st     uint8
	q      uint8 // признаки quality (SeriesQ*)
	lo, hi float64
}

// add учитывает значение метрики.
func (a *seriesAcc) add(bit uint8, lo, hi float64) {
	if a.st&bit == 0 {
		a.st |= bit
		a.lo, a.hi = lo, hi
		return
	}
	a.lo, a.hi = min(a.lo, lo), max(a.hi, hi)
}

// collect накапливает ячейки уровня lvl в точки шага step на [from, to].
func (s *Series) collect(lvl int, from, to, step int64, m Metric, acc []seriesAcc) {
	l := &s.levels[lvl]
	w := seriesLevelNs(lvl)
	b0, b1 := floorDiv(from, w), floorDiv(to, w)
	p0 := floorDiv(from, step)
	first := sort.Search(len(l.runs), func(i int) bool {
		return l.runs[i].start+int64(l.runs[i].n) > b0
	})
	for _, r := range l.runs[first:] {
		if r.start > b1 {
			break
		}
		j0 := max(b0-r.start, 0)
		j1 := min(b1-r.start, int64(r.n)-1)
		for j := j0; j <= j1; j++ {
			k := int(int64(r.off) + j)
			st := l.st[k]
			if st&cellFrames == 0 {
				continue
			}
			a := &acc[floorDiv((r.start+j)*w, step)-p0]
			a.st = a.st&^cellSyncMask | st&(cellSyncMask|cellFrames)
			switch {
			case m == MetricDt && st&cellDt != 0:
				a.add(cellDt, float64(l.dtMin[k]), float64(l.dtMax[k]))
			case m == MetricDev && st&cellDev != 0:
				a.add(cellDev, float64(l.dvMin[k]), float64(l.dvMax[k]))
			case m == MetricPhase && st&cellPhase != 0:
				a.add(cellPhase, float64(l.phMin[k]), float64(l.phMax[k]))
			case m == MetricState && l.qa != nil:
				a.q |= l.qa[k]
			}
		}
	}
}

// pyramid строит ряд по пирамиде.
func (r *Result) pyramid(q *SeriesQuery) *SeriesData {
	lvl, step := pickLevel(q.From, q.To, q.Px)
	p0 := floorDiv(q.From, step)
	n := int(floorDiv(q.To, step) - p0 + 1)
	acc := make([]seriesAcc, n)
	r.series[q.Stream].collect(lvl, q.From, q.To, step, q.Metric, acc)
	d := &SeriesData{
		Stream: q.Stream, Metric: q.Metric, LevelNs: step, From: q.From, To: q.To,
		X: make([]int64, n),
	}
	for i := range d.X {
		d.X[i] = (p0 + int64(i)) * step
	}
	if q.Metric == MetricState {
		r.stateOf(q, lvl, step, acc, d)
		return d
	}
	bit, scale := cellDt, 1.0
	switch q.Metric {
	case MetricDev:
		bit = cellDev
	case MetricPhase:
		bit, scale = cellPhase, 1e-3
	default:
	}
	d.Min, d.Max, d.Valid = make([]float64, n), make([]float64, n), make([]bool, n)
	for i := range acc {
		if acc[i].st&bit == 0 {
			continue
		}
		d.Valid[i] = true
		d.Min[i], d.Max[i] = roundNs(acc[i].lo*scale), roundNs(acc[i].hi*scale)
	}
	return d
}

// roundNs округляет значение в мкс до нс (float32 dt даёт хвосты разрядов).
func roundNs(v float64) float64 { return math.Round(v*1e3) / 1e3 }

// stateOf заполняет smpSynch и наличие кадров LAN A/B. У потока LAN A
// (B) — кадры самого потока, другая LAN — 0; у объединённого — кадры
// потоков LAN A и B того же ключа; у потока без RCT обе — null.
func (r *Result) stateOf(q *SeriesQuery, lvl int, step int64, acc []seriesAcc, d *SeriesData) {
	n := len(acc)
	d.Sync, d.LanA, d.LanB = make([]int8, n), make([]int8, n), make([]int8, n)
	d.Quality = make([]int16, n)
	for i := range acc {
		d.Sync[i], d.Quality[i] = -1, -1
		if acc[i].st&cellFrames != 0 {
			d.Sync[i] = int8(acc[i].st & cellSyncMask) //nolint:gosec // 0…3
			d.Quality[i] = int16(acc[i].q)
		}
		d.LanA[i], d.LanB[i] = -1, -1
	}
	m := &r.Streams[q.Stream]
	fill := func(dst []int8, frames []seriesAcc) {
		for i := range dst {
			dst[i] = 0
			if frames[i].st&cellFrames != 0 {
				dst[i] = 1
			}
		}
	}
	none := make([]seriesAcc, n)
	switch m.Source.LAN {
	case LANA:
		fill(d.LanA, acc)
		fill(d.LanB, none)
	case LANB:
		fill(d.LanA, none)
		fill(d.LanB, acc)
	case LANAB:
		for _, lan := range [2]LAN{LANA, LANB} {
			member := make([]seriesAcc, n)
			for k := range r.Streams {
				o := &r.Streams[k]
				if o.Key == m.Key && o.Source.LAN == lan && o.Source.File != CombinedFile {
					r.series[k].collect(lvl, q.From, q.To, step, MetricState, member)
				}
			}
			if lan == LANA {
				fill(d.LanA, member)
			} else {
				fill(d.LanB, member)
			}
		}
	default:
	}
}
