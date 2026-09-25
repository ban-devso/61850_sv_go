package analysis

import "slices"

// Группа «PRP P1 и общая причина джиттера»: флаг FlagCommonCause событий
// TIME_JITTER [PLAN, этап 5]. Файл принадлежит группе; окна TIME_JITTER
// ведёт группа «время» (timing.go), здесь — только сопоставление задержек
// между потоками.
//
// Задержка — переход TIME_JITTER потока (все они — задержки: при пороге
// |dt − Δt_frame| ≥ max(JitterMin, Δt_frame) ранний кадр потребовал бы
// dt ≤ 0). Задержки кадров, которые возникают в хосте захвата или
// коммутаторе, приходят у многих потоков файла одновременно: на xun.pcap —
// каждые 256 мс у 7 потоков из 8 в пределах 4,7 мс.
//
// Сопоставление — как у CAPTURE_LOSS (cross.go): задержки файла ждут
// в очереди по возрастанию метки кадра после задержки (Cur.TS). Окно
// открывает самая ранняя задержка a, в него входят задержки с меткой
// ≤ a + JitterCommonWindow. Окно решается, когда водяной знак файла прошёл
// его конец, или в Finish. Если в окне задержки у n различных потоков
// и n ≥ JitterCommonMinStreams и n ≥ JitterCommonShare · активных потоков
// файла, все задержки окна — общие; иначе необщей признаётся только a,
// и следующее окно открывает следующая задержка. Активные потоки — потоки
// файла, начавшиеся до конца задержки a и имевшие кадр не раньше её
// начала.
//
// Окно TIME_JITTER (агрегация JitterAggregate, timing.go) получает флаг,
// если общих задержек в нём больше половины: 2·общих > Count. Закрытое
// окно, у которого ещё есть нерешённые задержки, ждёт их решения
// (не больше одного на поток: окна агрегации длиннее окна сопоставления).
// Объединённый поток A+B не сопоставляется: его события не выдаются
// [PLAN, уточнения п. 8].

// jitterNote — задержка потока s в очереди файла: метки кадров до и после
// задержки и номер окна TIME_JITTER потока.
type jitterNote struct {
	start, end int64
	s          *stream
	win        uint32
}

// jitterFile — задержки файла, ждущие сопоставления.
type jitterFile struct {
	// pending — по возрастанию end.
	pending []jitterNote
	// wm — наибольший водяной знак файла, при котором решались окна;
	// mark — поколение отметок jitterStream.mark (подсчёт потоков окна).
	wm   int64
	mark uint32
}

// jitterStream — состояние сопоставления на уровне потока (в timingStream).
type jitterStream struct {
	// id — номер открытого окна TIME_JITTER; common и pend — его общих
	// и ещё не решённых задержек.
	id           uint32
	common, pend uint32
	// held — закрытое окно, ждущее решения heldPend задержек.
	held       Event
	heldID     uint32
	heldCommon uint32
	heldPend   uint32
	hasHeld    bool

	mark uint32
	// total — задержек потока, признанных общими (TimingMetrics.JitterCommon).
	total uint64
}

// jitterOpen начинает новое окно TIME_JITTER потока.
func (j *jitterStream) jitterOpen() {
	j.id++
	j.common, j.pend = 0, 0
}

// jitterNote ставит задержку перехода tr потока s в очередь файла; окно
// TIME_JITTER потока уже учло переход.
func (e *Engine) jitterNote(s *stream, tr *frameTransition) {
	if s.combined {
		return
	}
	j := &s.timing.common
	j.pend++
	jf := &s.fs.timing.common
	n := jitterNote{start: tr.Prev.TS, end: tr.Cur.TS, s: s, win: j.id}
	i := len(jf.pending)
	for i > 0 && jf.pending[i-1].end > n.end {
		i--
	}
	jf.pending = slices.Insert(jf.pending, i, n)
}

// jitterClose принимает закрытое окно TIME_JITTER потока s: выдаёт его, если
// все задержки решены, иначе задерживает до решения.
func (e *Engine) jitterClose(s *stream, win *Event) {
	j := &s.timing.common
	if j.pend == 0 || s.combined {
		e.jitterEmit(win, j.common)
		return
	}
	if j.hasHeld {
		// Не решённое за целое окно агрегации — решается как есть.
		e.jitterEmit(&j.held, j.heldCommon)
	}
	j.held, j.heldID, j.heldCommon, j.heldPend, j.hasHeld = *win, j.id, j.common, j.pend, true
}

// jitterEmit выдаёт окно TIME_JITTER с флагом общей причины по правилу
// большинства.
func (e *Engine) jitterEmit(win *Event, common uint32) {
	if 2*uint64(common) > uint64(win.Count) {
		win.Flags |= FlagCommonCause
	}
	e.emit(win)
}

// jitterOnFileFrame вызывается последним шагом Feed: решает окна
// сопоставления файла fs, конец которых прошёл водяной знак.
func (e *Engine) jitterOnFileFrame(fs *fileState) {
	if len(fs.timing.common.pending) > 0 {
		e.jitterRelease(fs, false)
	}
}

// jitterFinish решает все оставшиеся окна сопоставления (Finish, до
// закрытия окон TIME_JITTER).
func (e *Engine) jitterFinish() {
	for _, fs := range e.files {
		e.jitterRelease(fs, true)
	}
}

// jitterRelease решает окна сопоставления файла fs, конец которых прошёл
// водяной знак; при final — все.
func (e *Engine) jitterRelease(fs *fileState, final bool) {
	jf := &fs.timing.common
	w := e.cfg.JitterCommonWindow.Nanoseconds()
	if !final {
		jf.wm = max(jf.wm, e.watermark(fs))
	}
	for len(jf.pending) > 0 {
		if !final && jf.pending[0].end+w >= jf.wm {
			return
		}
		k := e.jitterWindow(fs, w)
		n := len(jf.pending) - k
		copy(jf.pending, jf.pending[k:])
		clear(jf.pending[n:])
		jf.pending = jf.pending[:n]
	}
}

// jitterWindow решает окно, открытое первой задержкой очереди файла fs,
// и возвращает, сколько задержек из начала очереди решено.
func (e *Engine) jitterWindow(fs *fileState, w int64) int {
	jf := &fs.timing.common
	a := &jf.pending[0]
	k := 1
	for k < len(jf.pending) && jf.pending[k].end <= a.end+w {
		k++
	}
	jf.mark++
	n := 0
	for i := range jf.pending[:k] {
		if j := &jf.pending[i].s.timing.common; j.mark != jf.mark {
			j.mark = jf.mark
			n++
		}
	}
	active := 0
	for _, s := range fs.streams {
		if s.firstTS < a.end && s.lastTS >= a.start {
			active++
		}
	}
	active = max(active, n)
	if n < e.cfg.JitterCommonMinStreams || float64(n) < e.cfg.JitterCommonShare*float64(active) {
		e.jitterResolve(a, false)
		return 1
	}
	for i := range jf.pending[:k] {
		e.jitterResolve(&jf.pending[i], true)
	}
	return k
}

// jitterResolve учитывает решение задержки в её окне TIME_JITTER; закрытое
// окно без нерешённых задержек выдаётся.
func (e *Engine) jitterResolve(n *jitterNote, common bool) {
	j := &n.s.timing.common
	if common {
		j.total++
	}
	switch {
	case n.win == j.id && j.pend > 0:
		j.pend--
		if common {
			j.common++
		}
	case j.hasHeld && n.win == j.heldID:
		j.heldPend--
		if common {
			j.heldCommon++
		}
		if j.heldPend == 0 {
			j.hasHeld = false
			e.jitterEmit(&j.held, j.heldCommon)
		}
	}
}
