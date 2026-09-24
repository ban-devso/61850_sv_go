package analysis

import (
	"math"
	"slices"
)

// standardRates — стандартные номинальные частоты, отсч./с [02, 3.3].
var standardRates = [...]int{1000, 1200, 4000, 4800, 12800, 14400, 15360, 96000}

// isStandardRate сообщает, есть ли частота в таблице [02, 3.3].
func isStandardRate(r int) bool {
	return slices.Contains(standardRates[:], r)
}

// maxWraps — сколько переносов smpCnt запоминает буфер прогрева для
// проверки модуля.
const maxWraps = 8

// warmBuf — буфер прогрева: наблюдения кадров и их валидные ASDU подряд.
// После прогрева буфер возвращается в Engine.pool и переиспользуется.
type warmBuf struct {
	frames []frameObs
	asdus  []asduObs
}

// warmState — прогрев потока до вывода частоты [PLAN 2.2].
type warmState struct {
	warmBuf
	started bool
	maxCnt  int
	lastCnt int
	hasCnt  bool
	// wraps — индексы кадров буфера, в которых smpCnt перенёсся через 0
	// (перенос внутри кадра или от предыдущего кадра); nwraps — сколько
	// всего переносов.
	wraps  [maxWraps]int32
	nwraps int
	// inFrame — перенос внутри кадра (между ASDU одного кадра).
	inFrame [maxWraps]bool
}

// isWrap сообщает, похож ли спад smpCnt prev → cur на перенос через 0,
// а не на шаг назад: после переноса значение не больше половины
// предыдущего (при переносе 3999 → 0…3 и после секундной паузы 3996 → 0
// [05, 11.3] cur мало, шаг назад на N < prev/2 переносом не считается).
func isWrap(prev, cur int) bool {
	return cur < prev && 2*cur <= prev
}

// warmStart берёт буфер из пула и учитывает поток в водяном знаке файла.
func (e *Engine) warmStart(s *stream, ts int64) {
	w := &s.warm
	w.started = true
	if n := len(e.pool); n > 0 {
		w.warmBuf = e.pool[n-1]
		e.pool = e.pool[:n-1]
	}
	fs := s.fs
	if fs.warming == 0 || ts < fs.warmMin {
		fs.warmMin = ts
	}
	fs.warming++
}

// warmAppend копирует наблюдение в буфер прогрева и сообщает, что прогрев
// окончен: перенос smpCnt с max + 1 из таблицы [02, 3.3], WarmupMaxASDU
// ASDU или WarmupMaxDuration от первого кадра потока.
func (e *Engine) warmAppend(s *stream, fr *frameObs, asdus []asduObs) bool {
	w := &s.warm
	if !w.started {
		e.warmStart(s, fr.TS)
	}
	idx := int32(len(w.frames)) //nolint:gosec // не больше WarmupMaxASDU
	o := *fr
	o.first = int32(len(w.asdus)) //nolint:gosec // не больше WarmupMaxASDU
	o.nValid = int32(len(asdus))  //nolint:gosec // ASDU в кадре < 2¹⁶
	w.frames = append(w.frames, o)
	w.asdus = append(w.asdus, asdus...)

	wrapped := false
	for k := range asdus {
		c := int(asdus[k].SmpCnt)
		if w.hasCnt && isWrap(w.lastCnt, c) {
			if w.nwraps < maxWraps {
				w.wraps[w.nwraps] = idx
				w.inFrame[w.nwraps] = k > 0
			}
			w.nwraps++
			wrapped = true
		}
		w.lastCnt, w.hasCnt = c, true
		w.maxCnt = max(w.maxCnt, c)
	}
	switch {
	case wrapped && isStandardRate(w.maxCnt+1):
		return true
	case len(w.asdus) >= max(e.cfg.WarmupMaxASDU, 1):
		return true
	default:
		return fr.TS-w.frames[0].TS >= e.cfg.WarmupMaxDuration.Nanoseconds()
	}
}

// endWarmup выводит частоту по буферу прогрева, прогоняет буфер через
// dispatch в исходном порядке и возвращает буфер в пул.
func (e *Engine) endWarmup(s *stream) {
	s.warming = false
	w := &s.warm
	if !w.started {
		return
	}
	e.inferStreamRate(s)
	fs := s.fs
	fs.warming--
	if fs.warming > 0 {
		fs.warmMin = math.MaxInt64
		for _, o := range fs.streams {
			if o.warming && o.warm.started {
				fs.warmMin = min(fs.warmMin, o.warm.frames[0].TS)
			}
		}
	}
	for k := range w.frames {
		f := &w.frames[k]
		e.dispatch(s, f, w.asdus[f.first:f.first+f.nValid])
	}
	e.pool = append(e.pool, warmBuf{frames: w.frames[:0], asdus: w.asdus[:0]})
	*w = warmState{}
}

// rateInput — данные буфера прогрева для вывода частоты.
type rateInput struct {
	maxCnt int
	// wraps — переносы smpCnt в буфере; clean — есть перенос, согласный
	// с модулем max + 1 по времени.
	wraps int
	clean bool
	// medDt — медиана положительных интервалов кадров, нс (0 — нет).
	medDt  int64
	noASDU int
	// smp — первый ASDU с полем smpRate (nil — поля нет).
	smp *asduObs
}

// rateResult — выведенная частота.
type rateResult struct {
	rate     int
	by       RateSource
	est      float64
	flags    RateFlags
	mismatch bool
}

// inferStreamRate выводит частоту потока по буферу прогрева.
func (e *Engine) inferStreamRate(s *stream) {
	w := &s.warm
	in := rateInput{
		maxCnt: w.maxCnt,
		wraps:  w.nwraps,
		medDt:  e.medianDt(w.frames),
		noASDU: max(int(w.frames[0].NoASDU), 1),
	}
	for k := range w.asdus {
		if w.asdus[k].HasSmpRate() {
			in.smp = &w.asdus[k]
			break
		}
	}
	in.clean = cleanWrap(w, in.maxCnt+1, in.medDt, in.noASDU)
	r := inferRate(&in, e.cfg.RateMismatch)
	s.rate, s.rateBy, s.rateEst, s.rateFlags, s.rateMismatch = r.rate, r.by, r.est, r.flags, r.mismatch
	s.maxCnt = w.maxCnt
	s.rateConfirm = r.by == RateInterval && r.flags&RateSnapped != 0
}

// confirmRate ищет в переходе перенос smpCnt частота−1 → 0 (между кадрами
// или внутри кадра); найденный перенос подтверждает частоту из таблицы:
// RateBy = RateWrap, флаг RateConfirmed.
func (s *stream) confirmRate(tr *frameTransition) {
	last := s.rate - 1
	prev := -1
	if tr.PrevASDU != nil {
		prev = int(tr.PrevASDU.SmpCnt)
	}
	for k := range tr.ASDUs {
		c := int(tr.ASDUs[k].SmpCnt)
		if prev == last && c == 0 {
			s.rateBy = RateWrap
			s.rateFlags |= RateConfirmed
			s.rateConfirm = false
			return
		}
		prev = c
	}
}

// inferRate выводит номинальную частоту [02, 3.3]:
//
//  1. Поле smpRate с учётом smpMod: 1 (или поля smpMod нет) — отсч./с;
//     2 — секунд на отсчёт (частота 1 при smpRate = 1, иначе < 1 отсч./с —
//     не используется); 0 — отсчётов на номинальный период: номинал сети
//     неизвестен, не используется. Неиспользованное поле — RateSmpRateUnused.
//  2. max smpCnt + 1, если он есть в таблице и в буфере был перенос через 0,
//     — RateWrap.
//  3. Иначе RateInterval. Если перенос был и согласен с модулем max + 1 по
//     времени (cleanWrap) — частота max + 1 (нестандартная). Если переноса не было
//     (дамп короче секунды, лимит буфера) или ни один перенос не согласен
//     с модулем (пауза или потери на переносе) — берётся стандартная
//     частота T ≥ max + 1, ближайшая к оценке noASDU / медиана dt, если
//     расхождение ≤ tol (RateSnapped), иначе max + 1. Это интерпретация
//     [02, 3.3] для коротких дампов и разрывов на переносе.
//
// mismatch — оценка по медиане dt расходится больше tol с max + 1 (если был
// перенос) или с выбранной частотой (если не было).
func inferRate(in *rateInput, tol float64) (r rateResult) {
	if in.medDt > 0 {
		r.est = float64(in.noASDU) * 1e9 / float64(in.medDt)
	}
	modulus := in.maxCnt + 1
	defer func() {
		ref := r.rate
		if in.wraps > 0 {
			ref = modulus
		}
		r.mismatch = r.est > 0 && ref > 0 && math.Abs(float64(ref)-r.est) > tol*float64(ref)
	}()

	if in.smp != nil {
		if rate, ok := smpRateValue(in.smp); ok {
			r.rate, r.by = rate, RateSmpRate
			return r
		}
		r.flags |= RateSmpRateUnused
	}
	if in.wraps > 0 && isStandardRate(modulus) {
		r.rate, r.by = modulus, RateWrap
		return r
	}
	r.rate, r.by = modulus, RateInterval
	if in.wraps == 0 {
		r.flags |= RateNoWrap
	}
	if in.wraps == 0 || !in.clean {
		if t, ok := snapRate(r.est, modulus, tol); ok {
			r.rate = t
			r.flags |= RateSnapped
		}
	}
	return r
}

// smpRateValue переводит smpRate с учётом smpMod в отсч./с [05, 1.3].
func smpRateValue(a *asduObs) (int, bool) {
	mod := uint16(1) // поля smpMod нет — отсчётов в секунду
	if a.SmpModLen > 0 {
		mod = a.SmpMod
	}
	switch {
	case a.SmpRate == 0:
		return 0, false
	case mod == 1:
		return int(a.SmpRate), true
	case mod == 2 && a.SmpRate == 1:
		return 1, true
	default:
		return 0, false
	}
}

// snapRate возвращает стандартную частоту T ≥ minRate, ближайшую к est,
// если |T − est| ≤ tol·T.
func snapRate(est float64, minRate int, tol float64) (int, bool) {
	if est <= 0 {
		return 0, false
	}
	best, bestD := 0, math.Inf(1)
	for _, t := range standardRates {
		if t < minRate {
			continue
		}
		if d := math.Abs(float64(t) - est); d < bestD {
			best, bestD = t, d
		}
	}
	if best == 0 || bestD > tol*float64(best) {
		return 0, false
	}
	return best, true
}

// cleanWrap сообщает, есть ли в буфере перенос smpCnt, согласный с модулем
// m по времени: шаг smpCnt последних ASDU соседних кадров по модулю m
// отличается от числа отсчётов за dt (dt / медиана · noASDU) не больше
// чем на max(2·noASDU, половину оценки). Перенос внутри кадра (ASDU одного
// кадра — подряд идущие отсчёты) согласен всегда. Пауза в секунду или
// потери на переносе дают несогласный перенос: max + 1 тогда не модуль.
func cleanWrap(w *warmState, m int, medDt int64, noASDU int) bool {
	for k := range min(w.nwraps, maxWraps) {
		if w.inFrame[k] {
			return true
		}
		i := int(w.wraps[k])
		if i == 0 || medDt <= 0 {
			continue
		}
		cur, prev := &w.frames[i], &w.frames[i-1]
		step := modStep(lastCnt(w, cur), lastCnt(w, prev), m)
		byTime := float64(cur.TS-prev.TS) / float64(medDt) * float64(noASDU)
		if math.Abs(float64(step)-byTime) <= max(float64(2*noASDU), byTime/2) {
			return true
		}
	}
	return false
}

// lastCnt — smpCnt последнего валидного ASDU кадра буфера.
func lastCnt(w *warmState, f *frameObs) int {
	return int(w.asdus[f.first+f.nValid-1].SmpCnt)
}

// medianDt возвращает медиану положительных интервалов между соседними
// кадрами буфера, нс (0 — интервалов нет). Буфер ограничен прогревом,
// поэтому интервалы после прогрева не хранятся.
func (e *Engine) medianDt(frames []frameObs) int64 {
	e.dts = e.dts[:0]
	for k := 1; k < len(frames); k++ {
		if d := frames[k].TS - frames[k-1].TS; d > 0 {
			e.dts = append(e.dts, d)
		}
	}
	if len(e.dts) == 0 {
		return 0
	}
	slices.Sort(e.dts)
	return e.dts[len(e.dts)/2]
}

// watermark возвращает водяной знак файла fs: метку захвата, до которой
// все потоки файла уже прогнали кадры через детекторы. Это метка
// последнего кадра файла, а при потоках в прогреве — не больше метки
// первого кадра их буферов (такой поток отдаёт события с опозданием до
// WarmupMaxDuration). События разрывов, которые ещё придут от потоков
// файла, имеют метку начала не меньше водяного знака, кроме кадров
// с меткой назад (CAPTURE_TIME_BACK): их метки могут быть меньше.
// Знак может убывать вместе с метками файла; монотонность при
// необходимости обеспечивает вызывающий.
func (e *Engine) watermark(fs *fileState) int64 {
	wm := fs.lastTS
	if fs.warming > 0 {
		wm = min(wm, fs.warmMin)
	}
	return wm
}
