package analysis

import (
	"math"
	"time"
)

// Пирамида рядов для графиков web-интерфейса [PLAN 4.1], [06, «Ряды»].
//
// На поток ведутся корзины 1 мс по времени захвата (индекс корзины —
// floor(TS / 1 мс), границы выровнены по Unix-времени). В корзине:
// min/max dt (мкс, float32), min/max отклонения smpCnt dev (int16 с
// насыщением), min/max φ кадра (нс, int32) и байт состояния: smpSynch
// последнего кадра корзины (0…3, 3 — прочие) и флаги «есть кадры», «есть
// dt», «есть dev», «есть φ». Всего 21 байт на непустую корзину.
// Признаки quality корзины (объединение по ASDU, биты SeriesQ*) — ещё
// байт, но только у потоков, где quality хоть раз не нулевой: у чистого
// потока массив признаков уровня не создаётся.
//
// Хранение разреженное: ячейки лежат кусками по seriesChunkLen подряд
// идущих корзин; пропуск до seriesHoleMax корзин заполняется пустыми
// ячейками, больший пропуск (пауза потока) начинает новый кусок. В Finish
// куски сжимаются в массивы точного размера с таблицей отрезков, и по
// уровню 1 мс агрегацией строятся уровни 10 мс, 100 мс и 1 с.
//
// Значения кадра считаются в dispatch после детекторов, по тому же
// переходу frameTransition:
//   - dt = Cur.TS − Prev.TS (у первого кадра потока нет);
//   - dev — по каждому переходу ASDU (между кадрами и внутри кадра),
//     step = (cur − prev) mod частота: 0 — дубль (dev 0), 2·step ≥ частота
//     — шаг назад (dev = step − частота < 0), иначе dev = step − 1;
//     ASDU со smpCnt ≥ частоты не сравниваются (как в format_counter.go);
//   - φ = (TS − smpCnt/частота) mod 1 с в (−0,5 с; 0,5 с] — по последнему
//     ASDU при smpSynch ≠ 0, без меток назад (как в phase.go).

const (
	// seriesBase — корзина нижнего уровня.
	seriesBase = int64(time.Millisecond)
	// SeriesLevels — уровней пирамиды: 1 мс, 10 мс, 100 мс, 1 с.
	SeriesLevels = 4
	// seriesFactor — во сколько раз корзина уровня больше предыдущей.
	seriesFactor = 10
	// seriesChunkLen — ячеек в куске при построении.
	seriesChunkLen = 256
	// seriesHoleMax — пропуск корзин, заполняемый пустыми ячейками.
	seriesHoleMax = 16
	// seriesBackMax — на сколько корзин назад метка кадра может попасть
	// в свою корзину; дальше (или в пропуск) кадр учитывается в последней.
	seriesBackMax = 64
)

// Биты байта состояния ячейки.
const (
	cellSyncMask uint8 = 0x03
	cellFrames   uint8 = 1 << 2
	cellDt       uint8 = 1 << 3
	cellDev      uint8 = 1 << 4
	cellPhase    uint8 = 1 << 5
)

// seriesLevelNs — ширина корзины уровня lvl, нс.
func seriesLevelNs(lvl int) int64 {
	w := seriesBase
	for range lvl {
		w *= seriesFactor
	}
	return w
}

// floorDiv — деление с округлением вниз (для отрицательных меток тоже).
func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// seriesChunk — кусок ячеек подряд идущих корзин [start, start+n).
type seriesChunk struct {
	start int64
	n     int
	dtMin [seriesChunkLen]float32
	dtMax [seriesChunkLen]float32
	dvMin [seriesChunkLen]int16
	dvMax [seriesChunkLen]int16
	phMin [seriesChunkLen]int32
	phMax [seriesChunkLen]int32
	st    [seriesChunkLen]uint8
	qa    [seriesChunkLen]uint8
}

// seriesBuilder накапливает ячейки уровня кусками.
type seriesBuilder struct {
	chunks []*seriesChunk
	cur    *seriesChunk
	last   int64 // индекс последней корзины
	// quality — была ячейка с ненулевыми признаками quality.
	quality bool
}

// cellAt возвращает ячейку корзины b: новые корзины добавляются в конец,
// корзина назад ищется в текущем куске не глубже seriesBackMax.
func (sb *seriesBuilder) cellAt(b int64) (*seriesChunk, int) {
	c := sb.cur
	switch {
	case c == nil:
		sb.newChunk(b)
	case b == sb.last:
	case b > sb.last:
		gap := b - sb.last - 1
		if gap <= seriesHoleMax && int64(c.n)+gap < seriesChunkLen {
			c.n += int(gap) + 1
		} else {
			sb.newChunk(b)
		}
		sb.last = b
	case b >= c.start && sb.last-b <= seriesBackMax:
		return c, int(b - c.start)
	}
	c = sb.cur
	return c, int(sb.last - c.start)
}

// newChunk начинает кусок с корзины b.
func (sb *seriesBuilder) newChunk(b int64) {
	c := &seriesChunk{start: b, n: 1}
	sb.chunks = append(sb.chunks, c)
	sb.cur, sb.last = c, b
}

// seriesRun — отрезок подряд идущих корзин [Start, Start+N) уровня,
// ячейки — с индекса Off в массивах уровня.
type seriesRun struct {
	start int64
	off   int32
	n     int32
}

// seriesLevel — уровень пирамиды в сжатом виде.
type seriesLevel struct {
	runs  []seriesRun
	dtMin []float32
	dtMax []float32
	dvMin []int16
	dvMax []int16
	phMin []int32
	phMax []int32
	st    []uint8
	// qa — признаки quality по ячейкам (SeriesQ*); nil — у всех ячеек 0.
	qa []uint8
}

// cells — число ячеек уровня.
func (l *seriesLevel) cells() int { return len(l.st) }

// bytes — память уровня в байтах (ячейки и отрезки).
func (l *seriesLevel) bytes() int64 {
	const cell = 4 + 4 + 2 + 2 + 4 + 4 + 1
	const run = 16
	return int64(l.cells())*cell + int64(len(l.qa)) + int64(len(l.runs))*run
}

// compact сжимает куски в уровень: смежные куски — один отрезок.
func (sb *seriesBuilder) compact() seriesLevel {
	total := 0
	for _, c := range sb.chunks {
		total += c.n
	}
	l := seriesLevel{
		dtMin: make([]float32, 0, total), dtMax: make([]float32, 0, total),
		dvMin: make([]int16, 0, total), dvMax: make([]int16, 0, total),
		phMin: make([]int32, 0, total), phMax: make([]int32, 0, total),
		st: make([]uint8, 0, total),
	}
	if sb.quality {
		l.qa = make([]uint8, 0, total)
	}
	for _, c := range sb.chunks {
		off := int32(len(l.st)) //nolint:gosec // ячеек уровня меньше 2³¹
		n := int32(c.n)         //nolint:gosec // не больше seriesChunkLen
		if k := len(l.runs) - 1; k >= 0 && l.runs[k].start+int64(l.runs[k].n) == c.start {
			l.runs[k].n += n
		} else {
			l.runs = append(l.runs, seriesRun{start: c.start, off: off, n: n})
		}
		l.dtMin = append(l.dtMin, c.dtMin[:c.n]...)
		l.dtMax = append(l.dtMax, c.dtMax[:c.n]...)
		l.dvMin = append(l.dvMin, c.dvMin[:c.n]...)
		l.dvMax = append(l.dvMax, c.dvMax[:c.n]...)
		l.phMin = append(l.phMin, c.phMin[:c.n]...)
		l.phMax = append(l.phMax, c.phMax[:c.n]...)
		l.st = append(l.st, c.st[:c.n]...)
		if l.qa != nil {
			l.qa = append(l.qa, c.qa[:c.n]...)
		}
	}
	*sb = seriesBuilder{}
	return l
}

// setDt учитывает dt (мкс) в ячейке i.
func (c *seriesChunk) setDt(i int, v float32) {
	if c.st[i]&cellDt == 0 {
		c.st[i] |= cellDt
		c.dtMin[i], c.dtMax[i] = v, v
		return
	}
	c.dtMin[i], c.dtMax[i] = min(c.dtMin[i], v), max(c.dtMax[i], v)
}

// setDev учитывает отклонение smpCnt в ячейке i.
func (c *seriesChunk) setDev(i int, v int16) {
	if c.st[i]&cellDev == 0 {
		c.st[i] |= cellDev
		c.dvMin[i], c.dvMax[i] = v, v
		return
	}
	c.dvMin[i], c.dvMax[i] = min(c.dvMin[i], v), max(c.dvMax[i], v)
}

// setPhase учитывает φ (нс) в ячейке i.
func (c *seriesChunk) setPhase(i int, v int32) {
	if c.st[i]&cellPhase == 0 {
		c.st[i] |= cellPhase
		c.phMin[i], c.phMax[i] = v, v
		return
	}
	c.phMin[i], c.phMax[i] = min(c.phMin[i], v), max(c.phMax[i], v)
}

// setSync отмечает кадр в ячейке i и smpSynch последнего кадра.
func (c *seriesChunk) setSync(i int, sync uint8) {
	c.st[i] = c.st[i]&^cellSyncMask | cellFrames | min(sync, syncOther)
}

// setQuality добавляет признаки quality q (SeriesQ*) в ячейку i.
func (sb *seriesBuilder) setQuality(c *seriesChunk, i int, q uint8) {
	if q != 0 {
		c.qa[i] |= q
		sb.quality = true
	}
}

// merge добавляет ячейку k уровня l (корзины в порядке времени) в ячейку i.
func (sb *seriesBuilder) merge(c *seriesChunk, i int, l *seriesLevel, k int) {
	st := l.st[k]
	if l.qa != nil {
		sb.setQuality(c, i, l.qa[k])
	}
	if st&cellDt != 0 {
		c.setDt(i, l.dtMin[k])
		c.setDt(i, l.dtMax[k])
	}
	if st&cellDev != 0 {
		c.setDev(i, l.dvMin[k])
		c.setDev(i, l.dvMax[k])
	}
	if st&cellPhase != 0 {
		c.setPhase(i, l.phMin[k])
		c.setPhase(i, l.phMax[k])
	}
	c.setSync(i, st&cellSyncMask)
}

// seriesDev — отклонение smpCnt на переходе prev → cur при частоте rate
// (см. комментарий к файлу), с насыщением до int16.
func seriesDev(prev, cur, rate int) int16 {
	step := modStep(cur, prev, rate)
	var d int
	switch {
	case step == 0:
	case rate > 0 && 2*step >= rate:
		d = step - rate
	case step < 0:
		d = step
	default:
		d = step - 1
	}
	return int16(min(max(d, math.MinInt16), math.MaxInt16)) //nolint:gosec // ограничено
}

// seriesPhase — φ кадра, нс в (−0,5 с; 0,5 с]; ok = false — кадр φ не
// даёт (smpSynch = 0, метка назад, частота не известна, smpCnt ≥ частоты).
func seriesPhase(ts int64, a *asduObs, back bool, rate int) (int32, bool) {
	if a.SmpSynch == 0 || back || rate <= 0 || int(a.SmpCnt) >= rate {
		return 0, false
	}
	return int32(signedPhase(ts - int64(a.SmpCnt)*nsPerSec/int64(rate))), true //nolint:gosec // |φ| ≤ 0,5 с
}

// frame учитывает кадр потока s (переход tr) в корзине 1 мс.
func (sb *seriesBuilder) frame(s *stream, tr *frameTransition) {
	c, i := sb.cellAt(floorDiv(tr.Cur.TS, seriesBase))
	last := &tr.ASDUs[len(tr.ASDUs)-1]
	c.setSync(i, last.SmpSynch)
	sb.setQuality(c, i, tr.Cur.Quality)
	if tr.Prev != nil {
		c.setDt(i, float32(tr.Dt)/1e3)
	}
	rate := s.rate
	prev := tr.PrevASDU
	for k := range tr.ASDUs {
		a := &tr.ASDUs[k]
		if prev != nil && (rate <= 0 || int(prev.SmpCnt) < rate && int(a.SmpCnt) < rate) {
			c.setDev(i, seriesDev(int(prev.SmpCnt), int(a.SmpCnt), rate))
		}
		prev = a
	}
	if phi, ok := seriesPhase(tr.Cur.TS, last, tr.Cur.Back, rate); ok {
		c.setPhase(i, phi)
	}
}

// Series — пирамида рядов потока (после Finish).
type Series struct {
	levels [SeriesLevels]seriesLevel
}

// buildSeries сжимает уровень 1 мс и строит верхние уровни агрегацией.
func buildSeries(sb *seriesBuilder) *Series {
	ser := &Series{}
	ser.levels[0] = sb.compact()
	for lvl := 1; lvl < SeriesLevels; lvl++ {
		child := &ser.levels[lvl-1]
		var up seriesBuilder
		for _, r := range child.runs {
			for j := range r.n {
				k := int(r.off + j)
				if child.st[k]&cellFrames == 0 {
					continue
				}
				c, i := up.cellAt(floorDiv(r.start+int64(j), seriesFactor))
				up.merge(c, i, child, k)
			}
		}
		ser.levels[lvl] = up.compact()
	}
	return ser
}

// Bytes — память пирамиды в байтах.
func (s *Series) Bytes() int64 {
	var n int64
	for i := range s.levels {
		n += s.levels[i].bytes()
	}
	return n
}

// Checkpoint — контрольная точка индекса «время → смещение в файле»:
// метка кадра и его позиция (capture.Position) [PLAN 4.1].
type Checkpoint struct {
	TS     int64
	Offset int64
	Num    uint64
}

// seekEvery — шаг контрольных точек по времени захвата.
const seekEvery = 64 * int64(time.Millisecond)

// seekIndex — контрольные точки файла; метки строго возрастают.
type seekIndex struct {
	pts  []Checkpoint
	next int64
}

// add ставит контрольную точку на кадр, если от предыдущей прошло не
// меньше seekEvery по времени захвата.
func (x *seekIndex) add(ts, offset int64, num uint64) {
	if len(x.pts) > 0 && ts < x.next {
		return
	}
	x.pts = append(x.pts, Checkpoint{TS: ts, Offset: offset, Num: num})
	x.next = ts + seekEvery
}

// seriesFinish переносит пирамиды рядов и индексы файлов в результат
// (порядок пирамид — как у streamMetrics).
func (e *Engine) seriesFinish(res *Result) {
	if e.opts.Series {
		res.series = make([]*Series, 0, len(res.Streams))
		for _, s := range e.order {
			if s.frames == 0 {
				continue
			}
			sb := s.series
			if sb == nil {
				sb = &seriesBuilder{}
			}
			res.series = append(res.series, buildSeries(sb))
			s.series = nil
		}
	}
	if e.opts.SeekIndex {
		res.index = make([][]Checkpoint, len(e.files))
		for i, fs := range e.files {
			res.index[i] = fs.seek.pts
		}
	}
}
