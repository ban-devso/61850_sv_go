package analysis

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Детальный ряд [06, «Ряды», level_ns: 0]: участок файла перечитывается
// с контрольной точки индекса (seekIndex) не позже нужного момента,
// кадры потока разбираются заново, и dt, dev, φ считаются по кадрам так
// же, как для пирамиды (series.go). Чтобы у первого кадра интервала был dt,
// читается и последняя непустая корзина 1 мс перед интервалом — в ней
// предыдущий кадр потока, даже если до него секунда паузы.

// FileOpener открывает файл file анализа (индекс Result.Files) для чтения
// с позиции pos (capture.OpenAt).
type FileOpener func(file int, pos capture.Position) (*capture.File, error)

// errDetailStop — кадр за концом интервала: чтение окончено.
var errDetailStop = errors.New("конец интервала")

// errDetailTooMany — кадров больше detailMaxFrames.
var errDetailTooMany = errors.New("слишком много кадров для детального ряда")

// detailScan — состояние построения детального ряда.
type detailScan struct {
	m        *StreamMetrics
	d        *SeriesData
	from, to int64
	stopAt   int64 // чтение заканчивается на кадре с меткой > stopAt

	df  decode.Frame
	opt decode.Options // Result.decode
	// Предыдущий кадр потока: метка и smpCnt последнего ASDU.
	hasPrev bool
	prevTS  int64
	prevCnt int
	// lastNum — номер последнего учтённого кадра (повторное чтение того же
	// участка вторым проходом пропускается).
	lastNum uint64
}

// detail строит детальный ряд потока q.Stream по файлу.
func (r *Result) detail(ctx context.Context, q *SeriesQuery) (*SeriesData, error) {
	m := &r.Streams[q.Stream]
	file := m.Source.File
	pts := r.index[file]
	st := &detailScan{
		m: m, from: q.From, to: q.To, opt: r.decode,
		d: &SeriesData{Stream: q.Stream, Metric: q.Metric, From: q.From, To: q.To},
	}
	fromBucket := floorDiv(q.From, seriesBase) * seriesBase
	start := fromBucket
	if prev, ok := r.series[q.Stream].prevBucket(floorDiv(q.From, seriesBase)); ok {
		prevStart := prev * seriesBase
		if prevStart < fromBucket-2*seekEvery {
			// Предыдущий кадр далеко: отдельный короткий проход по его корзине.
			st.stopAt = prevStart + seriesBase
			if err := st.scan(ctx, q.Open, file, checkpointAt(pts, prevStart)); err != nil {
				return nil, err
			}
		} else {
			start = prevStart
		}
	}
	st.stopAt = q.To
	if err := st.scan(ctx, q.Open, file, checkpointAt(pts, start)); err != nil {
		return nil, err
	}
	return st.d, nil
}

// prevBucket — индекс последней непустой корзины 1 мс раньше корзины b.
func (s *Series) prevBucket(b int64) (int64, bool) {
	l := &s.levels[0]
	i := sort.Search(len(l.runs), func(i int) bool { return l.runs[i].start >= b })
	for i--; i >= 0; i-- {
		r := l.runs[i]
		for j := min(int64(r.n)-1, b-1-r.start); j >= 0; j-- {
			if l.st[int64(r.off)+j]&cellFrames != 0 {
				return r.start + j, true
			}
		}
	}
	return 0, false
}

// checkpointAt — последняя контрольная точка с меткой ≤ ts (или первая).
func checkpointAt(pts []Checkpoint, ts int64) capture.Position {
	i := sort.Search(len(pts), func(i int) bool { return pts[i].TS > ts }) - 1
	i = max(i, 0)
	return capture.Position{Offset: pts[i].Offset, Num: pts[i].Num}
}

// scan читает файл с позиции pos до кадра с меткой > stopAt.
func (st *detailScan) scan(ctx context.Context, open FileOpener, file int, pos capture.Position) (err error) {
	f, err := open(file, pos)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	err = capture.Each(ctx, f, st.frame)
	if errors.Is(err, errDetailStop) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("детальный ряд: %w", err)
	}
	return nil
}

// frameVals — значения кадра потока для детального ряда.
type frameVals struct {
	last   *decode.ASDU // последний ASDU потока в кадре
	dev    int16        // отклонение smpCnt с наибольшим модулем
	hasDev bool
	cnt    int   // smpCnt последнего ASDU
	qa     uint8 // признаки quality ASDU потока (SeriesQ*)
}

// frame обрабатывает кадр файла.
func (st *detailScan) frame(cf *capture.Frame) error {
	if cf.TS > st.stopAt {
		return errDetailStop
	}
	if cf.Num <= st.lastNum {
		return nil
	}
	df := &st.df
	if df.DecodeWith(cf.Data, st.opt) != nil || !st.match(df) {
		return nil
	}
	v, ok := st.values(df)
	if !ok {
		return nil
	}
	back := st.hasPrev && cf.TS < st.prevTS
	dt, hasDt := cf.TS-st.prevTS, st.hasPrev
	st.hasPrev, st.prevTS, st.prevCnt, st.lastNum = true, cf.TS, v.cnt, cf.Num
	if cf.TS < st.from {
		return nil
	}
	d := st.d
	if len(d.X) >= detailMaxFrames {
		return errDetailTooMany
	}
	d.X = append(d.X, cf.TS)
	d.Frame = append(d.Frame, cf.Num)
	switch d.Metric {
	case MetricState:
		st.state(v.last.SmpSynch, v.qa)
	case MetricDt:
		st.value(float64(dt)/1e3, hasDt)
	case MetricDev:
		st.value(float64(v.dev), v.hasDev)
	default:
		ao := asduObs{SmpCnt: v.last.SmpCnt, SmpSynch: v.last.SmpSynch}
		phi, ok := seriesPhase(cf.TS, &ao, back, st.m.Rate)
		st.value(float64(phi)/1e3, ok)
	}
	return nil
}

// values разбирает ASDU потока в кадре: переходы smpCnt (от последнего
// ASDU предыдущего кадра и внутри кадра) и последний ASDU; ok = false —
// валидных ASDU потока нет.
func (st *detailScan) values(df *decode.Frame) (v frameVals, ok bool) {
	rate := st.m.Rate
	prev, prevOK := st.prevCnt, st.hasPrev
	for i := range df.ASDUs {
		a := &df.ASDUs[i]
		if !a.Valid || string(a.SvID) != st.m.Key.SvID {
			continue
		}
		cnt := int(a.SmpCnt)
		if prevOK && (rate <= 0 || prev < rate && cnt < rate) {
			dv := seriesDev(prev, cnt, rate)
			if !v.hasDev || abs16(dv) > abs16(v.dev) {
				v.dev, v.hasDev = dv, true
			}
		}
		prev, prevOK = cnt, true
		v.last, v.cnt = a, cnt
		if st.d.Metric == MetricState {
			var m uint16
			for c := range a.Channels() {
				if q := a.Quality(c).Bits(); q != 0 {
					m |= qualityAttrs(q)
				}
			}
			v.qa |= seriesQuality(m)
		}
	}
	return v, v.last != nil
}

// state добавляет состояние кадра: smpSynch, признаки quality и LAN потока.
func (st *detailScan) state(sync, qa uint8) {
	d := st.d
	d.Sync = append(d.Sync, int8(min(sync, syncOther))) //nolint:gosec // 0…3
	d.Quality = append(d.Quality, int16(qa))
	a, b := int8(-1), int8(-1)
	switch st.m.Source.LAN {
	case LANA:
		a, b = 1, 0
	case LANB:
		a, b = 0, 1
	default:
	}
	d.LanA, d.LanB = append(d.LanA, a), append(d.LanB, b)
}

// value добавляет значение кадра (min = max).
func (st *detailScan) value(v float64, ok bool) {
	d := st.d
	if !ok {
		v = 0
	}
	d.Min, d.Max, d.Valid = append(d.Min, v), append(d.Max, v), append(d.Valid, ok)
}

// match сообщает, относится ли кадр к потоку (кроме svID ASDU).
func (st *detailScan) match(df *decode.Frame) bool {
	k := &st.m.Key
	return df.Src == k.Src && df.Dst == k.Dst && df.APPID == k.APPID &&
		vidOf(df) == k.VID && lanOf(df) == st.m.Source.LAN
}

func abs16(v int16) int {
	if v < 0 {
		return -int(v)
	}
	return int(v)
}
