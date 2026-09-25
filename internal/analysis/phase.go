package analysis

import (
	"math"
	"slices"
)

// SMPCNT0_PHASE [02, 3.4], [05, 11.5], [PLAN 2.4, уточнения п. 3, 6].
// Файл принадлежит группе «межпотоковые».
//
// φ кадра = (t_кадра − smpCnt_последнего_ASDU / частота) mod 1 с — по кадрам
// с smpSynch ≠ 0 (последнего ASDU), без меток назад и smpCnt ≥ частоты.
//
// Участки. Фаза MU меняется на каждой паузе публикации, поэтому φ потока
// считается по участкам между разрывами [PLAN, уточнения п. 6]. Участок
// заканчивается на переходе, ставшем событием разрыва потока (SMPCNT_GAP,
// STREAM_LOST, WHOLE_SECOND_SKIP, PUBLISHER_PAUSE и позже CAPTURE_LOSS —
// gapStream.event), и на кадре с SMPCNT_BACK. φ участка — медиана по
// гистограмме (phaseAcc); память — гистограмма текущего участка и краткие
// итоги закрытых (phaseSegment), их число не больше числа событий разрыва.
// φ до и после разрыва — атрибуты события разрыва (Event.PhaseBefore,
// PhaseAfter), их проставляет phaseAttrs по итогам участков.
//
// Скачок φ: круговое среднее φ в окнах PhaseWindow по времени захвата;
// окно учитывается, если в нём не меньше PhaseWindowMinShare номинального
// числа кадров. Окно сравнивается с двумя предыдущими учтёнными: скачок
// внутри окна делит сдвиг между соседними окнами, а через одно окно виден
// целиком. Отличие > PhaseWarn → W с FlagPhaseJump; следующие два окна
// после скачка событий не дают (один скачок — одно событие). Разрыв потока
// начинает цепочку окон заново: скачок φ на разрыве — атрибут события
// разрыва, а не SMPCNT0_PHASE. SMPCNT_BACK цепочку не прерывает: шаг
// назад без паузы — не разрыв потока [PLAN, уточнения п. 1], и сдвиг φ на
// нём остаётся скачком (он же делит участки для медианы — см. выше).
//
// Сравнение группы — phaseCompare.

// nsPerSec — наносекунд в секунде: φ берётся по модулю 1 с.
const nsPerSec int64 = 1e9

const (
	// phaseInitN — отсчётов для оценки центра развёртки φ0.
	phaseInitN = 16
	// Точная часть гистограммы: ±phaseFineHalf корзин по phaseFineBin нс.
	phaseFineHalf = 4096
	phaseFineBins = 2 * phaseFineHalf
	phaseFineBin  = int64(1000)
	// Грубая часть: весь круг, phaseCoarseBins корзин по phaseCoarseBin нс.
	phaseCoarseBins = 1000
	phaseCoarseBin  = nsPerSec / phaseCoarseBins
)

// phaseHist — гистограмма отклонений φ от центра развёртки.
type phaseHist struct {
	fine   [phaseFineBins]uint32
	coarse [phaseCoarseBins]uint32
	// total — всех отсчётов; below — левее точной части, inFine — в ней.
	total, below, inFine uint64
}

// phaseAcc — медиана φ по гистограмме, развёрнутой около оценки φ0
// (медиана первых phaseInitN отсчётов): точная часть ±phaseFineHalf мкс
// с корзиной 1 мкс, грубая — весь круг ±0,5 с с корзиной 1 мс (медиана вне
// точной части — с точностью 1 мс). min/max — точные, развёрнутые около φ0.
type phaseAcc struct {
	n uint64
	// init — первые отсчёты до выбора центра развёртки ref.
	init  [phaseInitN]int64
	ninit int
	ref   int64
	hist  *phaseHist
	// lo, hi — наименьшее и наибольшее отклонение от ref.
	lo, hi int64
	// med — медиана как отклонение от ref (после finish).
	med int64
}

// add учитывает отсчёт φ.
func (a *phaseAcc) add(phi int64) {
	a.n++
	if a.ninit < 0 {
		a.insert(phi)
		return
	}
	a.init[a.ninit] = phi
	a.ninit++
	if a.ninit == phaseInitN {
		a.settle()
	}
}

// settle выбирает центр развёртки — медиану первых отсчётов — и переносит
// их в гистограмму; дальше ninit < 0.
func (a *phaseAcc) settle() {
	v := a.init[:a.ninit]
	base := v[0]
	for i := range v {
		v[i] = base + wrapHalf(v[i]-base)
	}
	slices.Sort(v)
	a.ref = modSec(v[(len(v)-1)/2])
	if a.hist == nil {
		a.hist = new(phaseHist)
	}
	for _, phi := range v {
		a.insert(modSec(phi))
	}
	a.ninit = -1
}

// insert кладёт отсчёт φ в гистограмму.
func (a *phaseAcc) insert(phi int64) {
	h := a.hist
	d := wrapHalf(phi - a.ref)
	if h.total == 0 {
		a.lo, a.hi = d, d
	}
	h.total++
	a.lo, a.hi = min(a.lo, d), max(a.hi, d)
	h.coarse[(d+nsPerSec/2)/phaseCoarseBin]++
	const half = phaseFineHalf * phaseFineBin
	switch {
	case d < -half:
		h.below++
	case d < half:
		h.fine[(d+half)/phaseFineBin]++
		h.inFine++
	}
}

// finish считает медиану; без отсчётов — ничего.
func (a *phaseAcc) finish() {
	if a.n == 0 {
		return
	}
	if a.ninit > 0 {
		a.settle()
	}
	a.med = min(max(a.hist.median(a.n), a.lo), a.hi)
}

// phi возвращает медиану φ в [0, 1 с) (после finish).
func (a *phaseAcc) phi() int64 {
	return modSec(a.ref + a.med)
}

// reset очищает накопитель для следующего участка; гистограмма
// переиспользуется.
func (a *phaseAcc) reset() {
	h := a.hist
	if h != nil && h.total > 0 {
		*h = phaseHist{}
	}
	*a = phaseAcc{hist: h}
}

// median возвращает медиану (нижнюю) как отклонение от ref.
func (h *phaseHist) median(n uint64) int64 {
	k := (n - 1) / 2
	if k >= h.below && k < h.below+h.inFine {
		c := h.below
		for i, v := range h.fine {
			if c += uint64(v); c > k {
				return int64(i-phaseFineHalf)*phaseFineBin + phaseFineBin/2
			}
		}
	}
	var c uint64
	for i, v := range h.coarse {
		if c += uint64(v); c > k {
			return int64(i)*phaseCoarseBin - nsPerSec/2 + phaseCoarseBin/2
		}
	}
	return 0
}

// phaseWindow — окно кругового среднего φ.
type phaseWindow struct {
	start    int64 // начало окна по времени захвата
	n        uint32
	sin, cos float64
	// Кадры начала и конца окна (для события скачка).
	firstNum, lastNum uint64
	firstTS, lastTS   int64
}

// phaseSegment — итог закрытого участка φ.
type phaseSegment struct {
	PhaseSegment
	// startBreak и endBreak — кадр перехода-разрыва, начавшего и закончившего
	// участок; 0 — начало или конец потока.
	startBreak, endBreak uint64
}

// PhaseSegment — участок φ потока между разрывами [PLAN, уточнения п. 6]:
// кадры и метки первого и последнего отсчёта φ, число отсчётов и медиана.
type PhaseSegment struct {
	StartFrame uint64 `json:"start_frame"`
	EndFrame   uint64 `json:"end_frame"`
	StartTS    int64  `json:"start_ts"`
	EndTS      int64  `json:"end_ts"`
	Samples    uint64 `json:"samples"`
	// Median — медиана φ участка, нс, в (−0,5 с; 0,5 с].
	Median int64 `json:"median_ns"`
}

// phaseStream — состояние фазы φ на уровне потока.
type phaseStream struct {
	// all — φ по всему потоку (метрики), seg — текущий участок.
	all, seg phaseAcc
	// Кадры первого и последнего отсчёта текущего участка; segBreak — кадр
	// разрыва, начавшего его (0 — начало потока).
	segFirstNum, segLastNum uint64
	segFirstTS, segLastTS   int64
	segBreak                uint64
	// segs — закрытые участки по порядку.
	segs []phaseSegment

	win phaseWindow
	// prev — φ двух последних учтённых окон (prev[0] — последнее), nprev —
	// сколько их есть; quiet — сколько ещё окон после скачка без событий.
	prev  [2]int64
	nprev int
	quiet int
	jumps uint32
}

// PhaseMetrics — метрики φ в StreamMetrics.Phase [02, 3.5], [05, 12.4].
type PhaseMetrics struct {
	// Samples — кадров, по которым считалась φ (smpSynch ≠ 0); 0 — φ нет.
	Samples uint64 `json:"samples"`
	// Median — медиана φ по всему потоку, нс, в [0, 1 с). Min и Max —
	// крайние φ, нс, развёрнутые около медианы (могут выйти за [0, 1 с)).
	Median int64 `json:"median_ns"`
	Min    int64 `json:"min_ns"`
	Max    int64 `json:"max_ns"`
	// Jumps — скачков φ (событий SMPCNT0_PHASE с FlagPhaseJump).
	Jumps uint32 `json:"jumps"`
	// Segments — участки φ между разрывами потока [PLAN, уточнения п. 6].
	Segments []PhaseSegment `json:"segments"`
}

// modSec приводит t к [0, 1 с).
func modSec(t int64) int64 {
	t %= nsPerSec
	if t < 0 {
		t += nsPerSec
	}
	return t
}

// wrapHalf приводит разность фаз d к [−0,5 с, 0,5 с).
func wrapHalf(d int64) int64 {
	return modSec(d+nsPerSec/2) - nsPerSec/2
}

// signedPhase приводит φ к (−0,5 с; 0,5 с] — вид φ в событиях.
func signedPhase(phi int64) int64 {
	phi = modSec(phi)
	if phi > nsPerSec/2 {
		phi -= nsPerSec
	}
	return phi
}

// onFrame вызывается на каждый кадр потока после вывода частоты (последним
// из детекторов dispatch): граница участка на разрыве и накопление φ.
func (p *phaseStream) onFrame(e *Engine, s *stream, tr *frameTransition) {
	gap := tr.Prev != nil && s.gap.event
	if gap || s.counter.back {
		p.cut(e, s, tr.Cur, gap)
	}
	a := &tr.ASDUs[len(tr.ASDUs)-1]
	if a.SmpSynch == 0 || tr.Cur.Back || s.rate <= 0 || int(a.SmpCnt) >= s.rate {
		return
	}
	phi := modSec(tr.Cur.TS - int64(a.SmpCnt)*nsPerSec/int64(s.rate))
	p.add(e, s, tr.Cur, phi)
}

// cut закрывает текущий участок на кадре fr — переходе-разрыве; gap —
// разрыв потока (а не SMPCNT_BACK): цепочка окон скачков начинается
// заново с fr.
func (p *phaseStream) cut(e *Engine, s *stream, fr *frameObs, gap bool) {
	p.closeSegment(fr.Num)
	p.segBreak = fr.Num
	if !gap {
		return
	}
	if p.win.n > 0 {
		p.closeWindow(e, s)
	}
	p.win = phaseWindow{start: fr.TS}
	p.nprev, p.quiet = 0, 0
}

// closeSegment сохраняет итог текущего участка (если в нём есть отсчёты),
// закончившегося разрывом на кадре brk (0 — конец потока).
func (p *phaseStream) closeSegment(brk uint64) {
	if p.seg.n == 0 {
		return
	}
	p.seg.finish()
	p.segs = append(p.segs, phaseSegment{
		PhaseSegment: PhaseSegment{
			StartFrame: p.segFirstNum, EndFrame: p.segLastNum,
			StartTS: p.segFirstTS, EndTS: p.segLastTS,
			Samples: p.seg.n,
			Median:  signedPhase(p.seg.phi()),
		},
		startBreak: p.segBreak,
		endBreak:   brk,
	})
	p.seg.reset()
}

// add учитывает отсчёт φ кадра fr.
func (p *phaseStream) add(e *Engine, s *stream, fr *frameObs, phi int64) {
	if p.all.n == 0 {
		p.win.start = fr.TS
	}
	if p.seg.n == 0 {
		p.segFirstNum, p.segFirstTS = fr.Num, fr.TS
	}
	p.segLastNum, p.segLastTS = fr.Num, fr.TS
	p.window(e, s, fr, phi)
	p.all.add(phi)
	p.seg.add(phi)
}

// window накапливает круговое среднее φ в окне PhaseWindow и закрывает
// окно, когда кадр fr вышел за его конец.
func (p *phaseStream) window(e *Engine, s *stream, fr *frameObs, phi int64) {
	span := e.cfg.PhaseWindow.Nanoseconds()
	if span <= 0 {
		return
	}
	w := &p.win
	if fr.TS >= w.start+span {
		p.closeWindow(e, s)
		*w = phaseWindow{start: w.start + (fr.TS-w.start)/span*span}
	}
	if w.n == 0 {
		w.firstNum, w.firstTS = fr.Num, fr.TS
	}
	w.n++
	w.lastNum, w.lastTS = fr.Num, fr.TS
	sin, cos := math.Sincos(2 * math.Pi * float64(phi) / float64(nsPerSec))
	w.sin += sin
	w.cos += cos
}

// closeWindow учитывает окно, если в нём достаточно кадров, и сравнивает
// его среднее с предыдущими учтёнными окнами.
func (p *phaseStream) closeWindow(e *Engine, s *stream) {
	w := &p.win
	perWin := float64(e.cfg.PhaseWindow.Nanoseconds()) * float64(s.rate) /
		(float64(max(s.noASDU, 1)) * float64(nsPerSec))
	if w.n == 0 || float64(w.n) < e.cfg.PhaseWindowMinShare*perWin {
		return
	}
	mean := math.Atan2(w.sin, w.cos) / (2 * math.Pi) * float64(nsPerSec)
	cur := modSec(int64(math.Round(mean)))
	ref, d := p.jumpFrom(cur)
	p.prev[1], p.prev[0] = p.prev[0], cur
	p.nprev = min(p.nprev+1, len(p.prev))
	if p.quiet > 0 {
		p.quiet--
		return
	}
	if abs64(d) <= e.cfg.PhaseWarn.Nanoseconds() {
		return
	}
	p.jumps++
	p.quiet = len(p.prev)
	ev := Event{
		Stream: s.key, Source: s.src,
		Code: CodeSmpCnt0Phase, Severity: Warning,
		StartFrame: w.firstNum, EndFrame: w.lastNum,
		StartTS: w.firstTS, EndTS: w.lastTS,
		Count:  1,
		Before: signedPhase(ref), After: signedPhase(ref + d),
		Dt:    d,
		Flags: FlagPhaseJump,
	}
	if e.periodMultiple(abs64(d), s.rate) {
		ev.Flags |= FlagSamplePeriodMultiple
	}
	e.emit(&ev)
}

// jumpFrom возвращает φ предыдущего учтённого окна, от которого сдвиг до
// cur наибольший, и этот сдвиг; без предыдущих окон — cur и 0.
func (p *phaseStream) jumpFrom(cur int64) (ref, d int64) {
	ref = cur
	for _, v := range p.prev[:p.nprev] {
		if dv := wrapHalf(cur - v); abs64(dv) > abs64(d) {
			ref, d = v, dv
		}
	}
	return ref, d
}

// finish закрывает последнее окно и участок и считает медиану потока.
func (p *phaseStream) finish(e *Engine, s *stream) {
	if p.all.n == 0 {
		return
	}
	p.closeWindow(e, s)
	p.closeSegment(0)
	p.all.finish()
}

// phaseFinish вызывается в Finish после syncFinish: медианы φ потоков
// и сравнение синхронных потоков каждого файла (объединённые потоки
// в сравнении не участвуют [PLAN, уточнения п. 8]).
func (e *Engine) phaseFinish() {
	for _, s := range e.order {
		s.phase.finish(e, s)
	}
	var c phaseCmp
	for _, fs := range e.files {
		e.phaseCompare(fs, &c)
	}
}

// phaseCmp — буферы сравнения группы, общие для файлов.
type phaseCmp struct {
	members []*stream
	cursor  []int
	points  []int64
	mem     []phaseMember
	vals    []int64
	agg     []phaseAgg
}

// phaseMember — участок потока на интервале сравнения.
type phaseMember struct {
	i   int // индекс потока в phaseCmp.members
	seg *PhaseSegment
	v   int64 // φ участка, развёрнутая около φ первого участка интервала
	// Вердикт phaseVerdict.
	sev      Severity
	mult, ok bool
}

// phaseAgg — событие SMPCNT0_PHASE потока (или раскола группы) по всем
// интервалам файла: число интервалов, наибольшая серьёзность, значения
// интервала с наибольшим |d| среди интервалов этой серьёзности, кадры —
// от первого до последнего участка.
type phaseAgg struct {
	n       uint32
	sev     Severity
	mult    bool
	v, m, d int64
	// Кадры и метки участков.
	startNum, endNum uint64
	startTS, endTS   int64
}

// add учитывает интервал с вердиктом sev, φ потока (подгруппы) v, медианой
// группы m и участком seg.
func (g *phaseAgg) add(sev Severity, mult bool, v, m int64, seg *PhaseSegment) {
	d := v - m
	if g.n == 0 || sev > g.sev || sev == g.sev && abs64(d) > abs64(g.d) {
		g.sev, g.mult, g.v, g.m, g.d = sev, mult, v, m, d
	}
	if g.n == 0 || seg.StartTS < g.startTS {
		g.startNum, g.startTS = seg.StartFrame, seg.StartTS
	}
	if g.n == 0 || seg.EndTS > g.endTS {
		g.endNum, g.endTS = seg.EndFrame, seg.EndTS
	}
	g.n++
}

// phaseCompare сравнивает φ синхронных потоков файла fs по общим по времени
// участкам [02, 3.4], [PLAN, уточнения п. 6]. Метки начала и конца всех
// участков делят время на интервалы; интервал короче PhaseWindow
// пропускается, на остальных участок, покрывающий интервал целиком, есть
// у своих потоков. Если таких потоков ≥ 2: φ их участков разворачиваются
// около φ первого, опорное значение m — нижняя медиана, размах — max −
// min, для каждого потока d = φ − m и вердикт phaseVerdict. Симметричный
// раскол — отмечена ровно половина потоков интервала, все по одну сторону
// от m (две подгруппы MU, например 4/4) — даёт одно событие на файл без
// потока (Event.IsPhaseSplit; источник — файл и общая LAN потоков): φ —
// нижняя медиана отмеченной подгруппы.
// Иначе отмеченные потоки дают события; событие потока на файл одно
// (phaseAgg).
func (e *Engine) phaseCompare(fs *fileState, c *phaseCmp) {
	c.members = c.members[:0]
	c.points = c.points[:0]
	for _, s := range fs.streams {
		if len(s.phase.segs) == 0 {
			continue
		}
		c.members = append(c.members, s)
		for i := range s.phase.segs {
			sg := &s.phase.segs[i]
			c.points = append(c.points, sg.StartTS, sg.EndTS)
		}
	}
	if len(c.members) < 2 {
		return
	}
	slices.Sort(c.points)
	c.points = slices.Compact(c.points)
	c.cursor = append(c.cursor[:0], make([]int, len(c.members))...)
	c.agg = append(c.agg[:0], make([]phaseAgg, len(c.members)+1)...)
	split := &c.agg[len(c.members)]
	span := e.cfg.PhaseWindow.Nanoseconds()
	for k := 1; k < len(c.points); k++ {
		a, b := c.points[k-1], c.points[k]
		if b-a < span {
			continue
		}
		e.phaseInterval(c, a, b, split)
	}
	var lan LAN
	for i, s := range c.members {
		if i == 0 {
			lan = s.src.LAN
		} else if s.src.LAN != lan {
			lan = LANNone
		}
	}
	if split.n > 0 {
		ev := phaseEvent(split)
		ev.Source = Source{File: fs.idx, LAN: lan}
		e.emit(&ev)
	}
	for i, s := range c.members {
		g := &c.agg[i]
		if g.n == 0 {
			continue
		}
		ev := phaseEvent(g)
		ev.Stream, ev.Source = s.key, s.src
		e.emit(&ev)
	}
}

// phaseInterval сравнивает участки на интервале [a, b] и добавляет
// вердикты в c.agg (раскол — в split).
func (e *Engine) phaseInterval(c *phaseCmp, a, b int64, split *phaseAgg) {
	c.mem = c.mem[:0]
	for i, s := range c.members {
		segs := s.phase.segs
		j := c.cursor[i]
		for j < len(segs) && segs[j].EndTS < b {
			j++
		}
		c.cursor[i] = j
		if j < len(segs) && segs[j].StartTS <= a {
			c.mem = append(c.mem, phaseMember{i: i, seg: &segs[j].PhaseSegment})
		}
	}
	if len(c.mem) < 2 {
		return
	}
	base := c.mem[0].seg.Median
	c.vals = c.vals[:0]
	for k := range c.mem {
		mb := &c.mem[k]
		mb.v = base + wrapHalf(mb.seg.Median-base)
		c.vals = append(c.vals, mb.v)
	}
	slices.Sort(c.vals)
	m := c.vals[(len(c.vals)-1)/2]
	spread := c.vals[len(c.vals)-1] - c.vals[0]
	// Отмеченные потоки; c.vals дальше — их φ.
	c.vals = c.vals[:0]
	var above, below int
	sev := Warning
	for k := range c.mem {
		mb := &c.mem[k]
		mb.sev, mb.mult, mb.ok = e.phaseVerdict(mb.v-m, spread, c.members[mb.i].rate)
		if !mb.ok {
			continue
		}
		c.vals = append(c.vals, mb.v)
		if mb.v > m {
			above++
		} else {
			below++
		}
		sev = max(sev, mb.sev)
	}
	n := len(c.vals)
	if n > 0 && 2*n == len(c.mem) && (above == 0 || below == 0) {
		slices.Sort(c.vals)
		v := c.vals[(n-1)/2]
		cnt := split.n
		for k := range c.mem {
			if mb := &c.mem[k]; mb.ok {
				split.add(sev, false, v, m, mb.seg)
			}
		}
		split.n = cnt + 1
		return
	}
	for k := range c.mem {
		if mb := &c.mem[k]; mb.ok {
			c.agg[mb.i].add(mb.sev, mb.mult, mb.v, m, mb.seg)
		}
	}
}

// phaseEvent строит событие SMPCNT0_PHASE по итогу g (поток и источник
// заполняет вызывающий): Before — φ потока (подгруппы), After — φ группы,
// Dt — расхождение d = Before − After, Count — интервалов сравнения.
func phaseEvent(g *phaseAgg) Event {
	ev := Event{
		Code: CodeSmpCnt0Phase, Severity: g.sev,
		StartFrame: g.startNum, EndFrame: g.endNum,
		StartTS: g.startTS, EndTS: g.endTS,
		Count:  g.n,
		Before: signedPhase(g.v), After: signedPhase(g.m),
		Dt: g.d,
	}
	if g.mult {
		ev.Flags |= FlagSamplePeriodMultiple
	}
	return ev
}

// phaseVerdict решает, попадает ли поток с отклонением d от медианы группы
// в событие [02, 3.4], [PLAN, уточнения п. 6]:
//
//   - размах > PhaseError и |d| > PhaseError/2 — E;
//   - размах > PhaseWarn и |d| > PhaseWarn/2 — W;
//   - |d| не меньше периода отсчёта с допуском PhasePeriodTol — W.
//
// Размах задаёт серьёзность группы, а в событие попадают потоки, далёкие от
// медианы больше чем на половину порога: при размахе больше порога такой
// поток есть всегда, а потоки основной группы (|d| мал) не попадают.
// mult — |d| кратно периоду отсчёта (periodMultiple): только флаг
// FlagSamplePeriodMultiple.
func (e *Engine) phaseVerdict(d, spread int64, rate int) (sev Severity, mult, ok bool) {
	ad := abs64(d)
	mult = e.periodMultiple(ad, rate)
	perr, pwarn := e.cfg.PhaseError.Nanoseconds(), e.cfg.PhaseWarn.Nanoseconds()
	tol := e.cfg.PhasePeriodTol.Nanoseconds()
	switch {
	case spread > perr && ad > perr/2:
		return Error, mult, true
	case spread > pwarn && ad > pwarn/2:
		return Warning, mult, true
	case rate > 0 && float64(ad) >= float64(nsPerSec)/float64(rate)-float64(tol):
		return Warning, mult, true
	default:
		return Info, false, false
	}
}

// periodMultiple сообщает, что расхождение ad ≥ 0 отличается от целого
// числа k ≥ 1 периодов отсчёта 1/rate не больше PhasePeriodTol.
func (e *Engine) periodMultiple(ad int64, rate int) bool {
	if rate <= 0 {
		return false
	}
	period := float64(nsPerSec) / float64(rate)
	k := math.Round(float64(ad) / period)
	return k >= 1 && math.Abs(float64(ad)-k*period) <= float64(e.cfg.PhasePeriodTol.Nanoseconds())
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// phaseKey — событие разрыва потока: поток, источник, кадр после разрыва.
type phaseKey struct {
	stream StreamKey
	src    Source
	frame  uint64
}

// phaseAttrs вызывается в Finish после crossFinish, когда все события
// разрывов выпущены: проставляет φ до и после разрыва (медианы соседних
// участков) событиям разрыва потока и SMPCNT_BACK [PLAN, уточнения п. 6].
// Событие находится по потоку, источнику и кадру после разрыва (EndFrame);
// у события, слитого в интервал, — по последнему разрыву.
func (e *Engine) phaseAttrs() {
	var at map[phaseKey][2]int64
	for _, s := range e.order {
		segs := s.phase.segs
		for j := 1; j < len(segs); j++ {
			if b := segs[j].startBreak; b != 0 && segs[j-1].endBreak == b {
				if at == nil {
					at = make(map[phaseKey][2]int64)
				}
				at[phaseKey{s.key, s.src, b}] = [2]int64{segs[j-1].Median, segs[j].Median}
			}
		}
	}
	if at == nil {
		return
	}
	for i := range e.sink.events {
		ev := &e.sink.events[i]
		switch ev.Code {
		case CodeSmpCntGap, CodeStreamLost, CodeWholeSecondSkip, CodePublisherPause,
			CodeCaptureLoss, CodeSmpCntBack:
		default:
			continue
		}
		if v, ok := at[phaseKey{ev.Stream, ev.Source, ev.EndFrame}]; ok {
			ev.PhaseBefore, ev.PhaseAfter, ev.HasPhase = v[0], v[1], true
		}
	}
}

// fill заполняет метрики φ.
func (p *phaseStream) fill(m *PhaseMetrics) {
	a := &p.all
	if a.n == 0 {
		return
	}
	med := a.phi()
	*m = PhaseMetrics{
		Samples:  a.n,
		Median:   med,
		Min:      med - (a.med - a.lo),
		Max:      med + (a.hi - a.med),
		Jumps:    p.jumps,
		Segments: make([]PhaseSegment, len(p.segs)),
	}
	for i := range p.segs {
		m.Segments[i] = p.segs[i].PhaseSegment
	}
}
