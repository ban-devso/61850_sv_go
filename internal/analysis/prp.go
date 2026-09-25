package analysis

// Группа «синхронизация и PRP», часть PRP [02, 3.2, 3.4]: PRP_SEQ_GAP по
// (Source, src MAC), объединённый поток A+B с дедупликацией по
// (smpCnt, SeqNr), PRP_LAN_MISSING. Файл принадлежит группе.
//
// Объединённый поток. Первая копия отсчёта (кадр серии ключа из LAN A или
// B) копируется в очередь движка и ждёт вторую копию Config.PRPPairWindow
// времени захвата; копия из другой LAN с тем же (smpCnt первого ASDU,
// SeqNr) помечает запись парной и отбрасывается, как и повтор в той же
// LAN [02, 3.2]. По истечении окна записи выходят из очереди в порядке
// поступления и подаются в объединённый поток ключа, если ключ встречался
// в обеих LAN. До этого кадры не копируются: ключ запоминает только
// отсчёты последнего окна, и их копии из второй LAN отбрасываются
// (объединённый поток начинается с первого отсчёта, пришедшего после
// появления второй LAN). Первые копии отсчётов идут в порядке отсчётов,
// поэтому объединённый поток упорядочен.
//
// PRP_LAN_MISSING. Запись без пары — отсчёт есть только в LAN P, в другой
// LAN M его нет. Подряд идущие такие записи собираются в серию, и событие
// выдаётся, только когда LAN M жива и до, и после серии:
//   - до: M уже начиналась — её первый SeqNr ключа не позже SeqNr записи
//     (иначе это начало захвата M, файлы eth0/eth1 стартуют не одновременно);
//   - после: M снова дала отсчёт ключа (парный или только в M); если этого
//     не случилось до конца, серия — событие, только когда файл M
//     продолжался дольше окна после серии (иначе это конец захвата M).
//
// Отсчёт, пропавший в обеих LAN (пауза публикации), в очередь не попадает
// и события не даёт. Серия в первые Config.StartArtifact файла M —
// артефакт старта захвата [02, 3.4 CAPTURE_LOSS], [05, 11.4]: она попадает
// только в метрики OnlyA/OnlyB, без события [PLAN, уточнения п. 8]. Номера кадров события — из файла LAN P (FrameFile,
// FrameLAN = P); Before и After — smpCnt первого и последнего отсчёта.

// prpSeqSpan — допуск перестановки кадров по SeqNr. Поиск второй копии по
// очереди ключа не проверяет записи с SeqNr раньше искомого больше чем на
// prpSeqSpan (SeqNr в очереди растёт); SeqNr MAC, упавший больше чем на
// prpSeqSpan, — перезапуск счётчика источника, а не опоздавший кадр.
const prpSeqSpan = 256

// Индексы LAN A и B в массивах группы.
const (
	prpA = 0
	prpB = 1
)

// prpIdx возвращает индекс LAN A или B.
func prpIdx(l LAN) int {
	if l == LANB {
		return prpB
	}
	return prpA
}

// prpLAN возвращает LAN по индексу.
func prpLAN(i int) LAN {
	if i == prpB {
		return LANB
	}
	return LANA
}

// fifo — очередь с абсолютными позициями элементов: позиция не меняется,
// пока элемент в очереди. Буфер растёт удвоением и дальше переиспользуется.
type fifo[T any] struct {
	buf        []T
	head, tail uint64
}

func (q *fifo[T]) size() uint64 { return q.tail - q.head }

// at возвращает элемент в позиции pos ∈ [head, tail).
func (q *fifo[T]) at(pos uint64) *T {
	return &q.buf[pos&uint64(len(q.buf)-1)] //nolint:gosec // длина буфера — степень двойки > 0
}

// push добавляет элемент и возвращает его позицию.
func (q *fifo[T]) push(v T) uint64 {
	if q.size() == uint64(len(q.buf)) {
		q.grow()
	}
	pos := q.tail
	*q.at(pos) = v
	q.tail++
	return pos
}

func (q *fifo[T]) grow() {
	n := max(16, 2*len(q.buf))
	buf := make([]T, n)
	mask := uint64(n - 1) //nolint:gosec // n > 0
	for p := q.head; p < q.tail; p++ {
		buf[p&mask] = *q.at(p)
	}
	q.buf = buf
}

// prpPending — первая копия отсчёта в очереди объединённого потока.
type prpPending struct {
	ks  *keyState
	obs frameObs
	// asdu — позиция первого ASDU в prpEngine.asdus, n — число ASDU.
	asdu   uint64
	n      uint32
	cnt    uint16 // smpCnt первого ASDU
	paired bool   // пришла копия из другой LAN
}

// prpEngine — состояние группы на уровне движка: очередь первых копий всех
// ключей в порядке поступления и их ASDU.
type prpEngine struct {
	pend  fifo[prpPending]
	asdus fifo[asduObs]
	// rel и out — запись, выходящая из очереди, и её ASDU подряд: указатели
	// на них уходят в объединённый поток, поэтому они живут в движке.
	rel prpPending
	out []asduObs
	// macs — состояния (Source, src MAC) в порядке первого кадра: для
	// выдачи задержанных разрывов в Finish.
	macs []*macState
}

// prpLANState — LAN ключа в объединённом анализе.
type prpLANState struct {
	s        *stream // поток ключа в этой LAN (последний встреченный)
	firstSeq uint16
	has      bool
}

// prpRun — серия подряд идущих отсчётов, которых нет в одной LAN.
type prpRun struct {
	startNum, endNum uint64
	startTS, endTS   int64
	frames           uint32
	asdus            uint64
	// file — файл первого кадра серии; startCnt, endCnt — smpCnt первого
	// и последнего отсчёта.
	file             int32
	startCnt, endCnt uint16
	open             bool
}

// prpKey — состояние группы на уровне ключа потока (все источники).
type prpKey struct {
	// q — позиции записей ключа в prpEngine.pend (подпоследовательность
	// очереди движка в том же порядке).
	q   fifo[uint64]
	lan [2]prpLANState
	// miss — серия отсчётов, которых нет в LAN (индекс — LAN без отсчётов).
	miss [2]prpRun
	// pairs — отсчётов, пришедших по обеим LAN; only — ASDU, пришедших
	// только по одной LAN (индекс — LAN, где они есть) в событиях
	// PRP_LAN_MISSING; wrong — кадров ключа с LanId не A/B.
	pairs uint64
	only  [2]uint64
	wrong uint64
	// pre — отсчёты ключа за последнее окно до того, как он встретился
	// в обеих LAN (в объединённый поток они не идут).
	pre fifo[prpPre]
}

// prpPre — отсчёт ключа до появления второй LAN.
type prpPre struct {
	ts     int64
	seq    uint16
	cnt    uint16
	lan    LAN
	paired bool
}

// prpMAC — состояние группы на уровне (Source, src MAC): наибольший
// принятый SeqNr, его кадр и задержанный разрыв.
type prpMAC struct {
	gaps, lost uint64
	has        bool
	maxSeq     uint16
	maxNum     uint64
	maxTS      int64
	// gap — разрыв (maxSeq, SeqNr следующего кадра) ждёт один кадр MAC:
	// опоздавшие кадры с SeqNr внутри разрыва (перестановка) его сокращают
	// [05, 6.1]. lo — первый пропущенный SeqNr, left — ещё не пришло.
	gap     Event
	gapLo   uint16
	left    int32
	pending bool
	// gapS — поток первой серии кадра, закрывшего разрыв (nil — кадр без
	// валидных ASDU или не SV); gapDone — gapS уже провёл этот кадр через
	// dispatch, gapBreak — переход на нём стал событием разрыва потока
	// [PLAN, уточнения п. 8].
	gapS     *stream
	gapDone  bool
	gapBreak bool
}

// prpStream — состояние группы на уровне потока.
type prpStream struct {
	s       *stream
	lsduBad uint64
	// hold — выпущенные разрывы SeqNr, закрытые кадром этого потока, ещё
	// не прошедшим dispatch (поток в прогреве), по возрастанию EndFrame.
	hold []Event
}

// PRPLANMetrics — метрики одной LAN потока [02, 3.5].
type PRPLANMetrics struct {
	Frames uint64 `json:"frames"` // кадров потока, полученных по LAN
	// SeqGaps и SeqLost — разрывы SeqNr (Source, src MAC) и сумма
	// пропущенных SeqNr, в том числе ставшие атрибутом события разрыва
	// потока вместо PRP_SEQ_GAP; общие для svID одного src MAC.
	SeqGaps uint64 `json:"seq_gaps"`
	SeqLost uint64 `json:"seq_lost"`
	LSDUBad uint64 `json:"lsdu_bad"` // кадров с неверным LSDUsize
}

// PRPMetrics — метрики группы в StreamMetrics.PRP [02, 3.5]. У потока без
// RCT нулевые. У потока одной LAN заполнена её структура (A или B); у
// объединённого потока — обе, а также Pairs, OnlyA, OnlyB и OneLANShare.
type PRPMetrics struct {
	RCT bool `json:"rct"` // кадры потока несут PRP RCT
	// LANs — где встречался ключ потока: LANA, LANB, LANAB (обе),
	// LANOther (только LanId не A/B).
	LANs LAN           `json:"lans"`
	A    PRPLANMetrics `json:"a"`
	B    PRPLANMetrics `json:"b"`
	// WrongLAN — кадров с LanId не A/B (у потока такой LAN и у объединённого
	// — по ключу).
	WrongLAN uint64 `json:"wrong_lan"`
	// Pairs — отсчётов объединённого потока, пришедших по обеим LAN
	// (вторые копии отброшены).
	Pairs uint64 `json:"pairs"`
	// OnlyA и OnlyB — отсчётов (ASDU), пришедших только по LAN A или B,
	// когда поток дублируется (PRP_LAN_MISSING); OneLANShare — их доля
	// от ASDU объединённого потока.
	OnlyA       uint64  `json:"only_a"`
	OnlyB       uint64  `json:"only_b"`
	OneLANShare float64 `json:"one_lan_share"`
}

// prpOnMACFrame вызывается в порядке поступления на каждый кадр с RCT
// один раз (шаг 4 Feed), до увеличения счётчика ms.n: на кадр SV и на кадр
// не SV (supervision и т.п.) src MAC, уже встречавшегося в SV источника.
// s — поток первой серии кадра или nil, если валидных ASDU нет или кадр
// не SV.
//
// PRP_SEQ_GAP. Разрыв ищется от наибольшего принятого SeqNr MAC, а не от
// предыдущего кадра (ядро передаёт lost от предыдущего; он здесь не
// используется): кадр с SeqNr больше наибольшего на d > 1 открывает разрыв
// в d − 1 SeqNr, кадр с SeqNr не больше наибольшего — опоздавший или дубль.
// Разрыв выдаётся со следующим кадром MAC за наибольшим SeqNr (или
// в Finish) за вычетом опоздавших кадров внутри него; закрытый полностью
// разрыв — перестановка, не событие. Событие относится к потоку кадра,
// открывшего разрыв, без потока — к ключу из одного src MAC.
//
// Одно явление — одно событие [PLAN, уточнения п. 8]: если переход потока
// на кадре, закрывшем разрыв, стал событием разрыва потока (SMPCNT_GAP,
// STREAM_LOST, WHOLE_SECOND_SKIP, PUBLISHER_PAUSE, в том числе позже
// переклассифицированный в CAPTURE_LOSS), разрыв SeqNr — его атрибут
// SeqGap, и PRP_SEQ_GAP не выдаётся. Решение принимает dispatch этого кадра
// (prpStream.onFrame): задержка CAPTURE_LOSS на него не влияет — она
// меняет только код события разрыва. Если поток кадра ещё в прогреве,
// разрыв ждёт в prpStream.hold, пока поток не проведёт кадр через dispatch.
// Проверяется поток первой серии кадра.
func (e *Engine) prpOnMACFrame(ms *macState, s *stream, fr *frameObs, _ int32) {
	p := &ms.prp
	if !p.has {
		p.has = true
		p.maxSeq, p.maxNum, p.maxTS = fr.Seq, fr.Num, fr.TS
		e.prp.macs = append(e.prp.macs, ms)
		return
	}
	d := int32(int16(fr.Seq - p.maxSeq)) //nolint:gosec // знаковое окно 16 бит
	switch {
	case d < -prpSeqSpan:
		// SeqNr начался заново (перезапуск источника): отсчёт от него.
		e.prpGapFlush(ms)
		p.maxSeq, p.maxNum, p.maxTS = fr.Seq, fr.Num, fr.TS
		return
	case d <= 0:
		off := int32(int16(fr.Seq - p.gapLo)) //nolint:gosec // знаковое окно 16 бит
		if p.pending && off >= 0 && off < p.gap.SeqGap {
			p.left--
			p.pending = p.left > 0
		}
		return
	}
	e.prpGapFlush(ms)
	if d > 1 {
		p.gap = Event{
			Stream:     StreamKey{Src: ms.id.src},
			Source:     Source{File: int(ms.id.file), LAN: ms.id.lan},
			Code:       CodePRPSeqGap,
			Severity:   CodePRPSeqGap.DefaultSeverity(),
			StartFrame: p.maxNum, EndFrame: fr.Num,
			StartTS: p.maxTS, EndTS: fr.TS,
			Count:  1,
			Before: int64(p.maxSeq), After: int64(fr.Seq),
			Dt:     fr.TS - p.maxTS,
			SeqGap: d - 1,
		}
		if s != nil {
			p.gap.Stream = s.key
		}
		p.gapLo, p.left, p.pending = p.maxSeq+1, d-1, true
		p.gapS, p.gapDone, p.gapBreak = s, false, false
	}
	p.maxSeq, p.maxNum, p.maxTS = fr.Seq, fr.Num, fr.TS
}

// prpGapFlush выдаёт задержанный разрыв SeqNr MAC.
func (e *Engine) prpGapFlush(ms *macState) {
	p := &ms.prp
	if !p.pending {
		return
	}
	p.pending = false
	ev := &p.gap
	ev.SeqGap = p.left
	p.gaps++
	p.lost += uint64(p.left) //nolint:gosec // left > 0
	switch {
	case p.gapDone && p.gapBreak:
		// Атрибут события разрыва потока.
	case p.gapDone || p.gapS == nil:
		e.prpSeqEmit(ev)
	default:
		p.gapS.prp.hold = append(p.gapS.prp.hold, *ev)
	}
	p.gapS = nil
}

// prpSeqEmit выдаёт PRP_SEQ_GAP.
func (e *Engine) prpSeqEmit(ev *Event) {
	e.prpStartArtifact(ev, e.file(ev.Source.File))
	e.emit(ev)
}

// prpStartArtifact помечает событие, начавшееся в первые
// Config.StartArtifact файла fs, как артефакт старта захвата (I) [05, 11.4].
func (e *Engine) prpStartArtifact(ev *Event, fs *fileState) {
	if ev.StartTS-fs.firstTS < e.cfg.StartArtifact.Nanoseconds() {
		ev.Flags |= FlagStartArtifact
		ev.Severity = Info
	}
}

// prpCombine вызывается в порядке поступления для каждой серии кадра
// из LAN A или B после её потока (шаг 6 Feed). ks.bothLANs() сообщает,
// встречался ли ключ в обеих LAN. Отобранные кадры группа отдаёт
// в e.feedStream(e.combinedStream(ks), fr, asdus); задержанные кадры
// должны быть скопированы (fr и asdus после возврата не действительны).
func (e *Engine) prpCombine(ks *keyState, s *stream, fr *frameObs, asdus []asduObs) {
	if len(asdus) == 0 {
		return
	}
	e.prpRelease(fr.TS - e.cfg.PRPPairWindow.Nanoseconds())
	k := &ks.prp
	ls := &k.lan[prpIdx(fr.LAN)]
	if !ls.has {
		ls.has, ls.firstSeq = true, fr.Seq
	}
	ls.s = s
	cnt := asdus[0].SmpCnt
	limit := fr.TS - e.cfg.PRPPairWindow.Nanoseconds()
	if k.pre.size() > 0 {
		if k.preMatch(fr, cnt, limit) {
			return
		}
	}
	if !ks.bothLANs() {
		// Объединённого потока пока нет: кадр не копируется, запоминается
		// только отсчёт, чтобы копия из второй LAN, если она начнётся
		// в пределах окна, была отброшена, а не подана первой.
		k.pre.push(prpPre{ts: fr.TS, seq: fr.Seq, cnt: cnt, lan: fr.LAN})
		return
	}
	if !e.prpMatch(k, fr, cnt) {
		e.prpPush(ks, fr, asdus)
	}
}

// preMatch удаляет из k.pre отсчёты с меткой раньше limit и ищет копию
// отсчёта (SeqNr, smpCnt); найденная копия — кадр отбрасывается (true),
// копия из другой LAN — пара.
func (k *prpKey) preMatch(fr *frameObs, cnt uint16, limit int64) bool {
	for k.pre.size() > 0 && k.pre.at(k.pre.head).ts < limit {
		k.pre.head++
	}
	for pos := k.pre.tail; pos > k.pre.head; {
		pos--
		r := k.pre.at(pos)
		if r.seq != fr.Seq || r.cnt != cnt {
			continue
		}
		if r.lan != fr.LAN && !r.paired {
			r.paired = true
			k.pairs++
		}
		return true
	}
	return false
}

// prpMatch ищет в очереди ключа копию отсчёта (smpCnt, SeqNr) от новых
// записей к старым. Копия из другой LAN делает запись парной; кадр
// с найденной копией (вторая копия или повтор) отбрасывается — true.
func (e *Engine) prpMatch(k *prpKey, fr *frameObs, cnt uint16) bool {
	for pos := k.q.tail; pos > k.q.head; {
		pos--
		en := e.prp.pend.at(*k.q.at(pos))
		d := int16(en.obs.Seq - fr.Seq) //nolint:gosec // знаковое окно 16 бит
		if d < -prpSeqSpan {
			return false
		}
		if d != 0 || en.cnt != cnt {
			continue
		}
		if en.obs.LAN != fr.LAN && !en.paired {
			en.paired = true
			k.pairs++
		}
		return true
	}
	return false
}

// prpPush копирует первую копию отсчёта в очередь.
func (e *Engine) prpPush(ks *keyState, fr *frameObs, asdus []asduObs) {
	p := &e.prp
	first := p.asdus.tail
	for i := range asdus {
		p.asdus.push(asdus[i])
	}
	pos := p.pend.push(prpPending{
		ks:   ks,
		obs:  *fr,
		asdu: first,
		n:    uint32(len(asdus)), //nolint:gosec // ASDU в кадре < 2¹⁶
		cnt:  asdus[0].SmpCnt,
	})
	ks.prp.q.push(pos)
}

// prpRelease выпускает из очереди записи с меткой раньше limit.
func (e *Engine) prpRelease(limit int64) {
	p := &e.prp
	for p.pend.size() > 0 && p.pend.at(p.pend.head).obs.TS < limit {
		e.prpReleaseHead()
	}
}

// prpReleaseHead выпускает первую запись очереди: классифицирует её
// и подаёт в объединённый поток, если ключ встречался в обеих LAN.
func (e *Engine) prpReleaseHead() {
	p := &e.prp
	p.rel = *p.pend.at(p.pend.head)
	p.pend.head++
	en := &p.rel
	en.ks.prp.q.head++
	p.out = p.out[:0]
	for i := range uint64(en.n) {
		p.out = append(p.out, *p.asdus.at(en.asdu + i))
	}
	p.asdus.head += uint64(en.n)
	if !en.ks.bothLANs() {
		return
	}
	e.prpClassify(en)
	e.feedStream(e.combinedStream(en.ks), &en.obs, p.out)
}

// prpClassify ведёт серии отсчётов, которых нет в одной LAN (см. начало
// файла): отсчёт LAN подтверждает, что она жива после её серии.
func (e *Engine) prpClassify(en *prpPending) {
	ks := en.ks
	if en.paired {
		e.prpFlush(ks, prpA)
		e.prpFlush(ks, prpB)
		return
	}
	have := prpIdx(en.obs.LAN)
	miss := 1 - have
	e.prpFlush(ks, have)
	k := &ks.prp
	lm := &k.lan[miss]
	if !lm.has || int16(en.obs.Seq-lm.firstSeq) < 0 { //nolint:gosec // знаковое окно 16 бит
		return // LAN miss ещё не началась
	}
	r := &k.miss[miss]
	if !r.open {
		*r = prpRun{open: true, startNum: en.obs.Num, startTS: en.obs.TS, file: en.obs.File, startCnt: en.cnt}
	}
	r.endNum, r.endTS, r.endCnt = en.obs.Num, en.obs.TS, en.cnt
	r.frames++
	r.asdus += uint64(en.n)
}

// prpFlush выдаёт PRP_LAN_MISSING по открытой серии отсчётов, которых нет
// в LAN miss.
func (e *Engine) prpFlush(ks *keyState, miss int) {
	k := &ks.prp
	r := &k.miss[miss]
	if !r.open {
		return
	}
	r.open = false
	have := 1 - miss
	k.only[have] += r.asdus
	ev := Event{
		Stream:     ks.key,
		Source:     Source{File: CombinedFile, LAN: LANAB},
		Code:       CodePRPLanMissing,
		Severity:   CodePRPLanMissing.DefaultSeverity(),
		StartFrame: r.startNum, EndFrame: r.endNum,
		StartTS: r.startTS, EndTS: r.endTS,
		FrameFile: int(r.file),
		FrameLAN:  prpLAN(have),
		Count:     r.frames,
		Before:    int64(r.startCnt), After: int64(r.endCnt),
	}
	e.prpStartArtifact(&ev, k.lan[miss].s.fs)
	if ev.Flags.Has(FlagStartArtifact) {
		// Артефакт старта захвата — только в метриках OnlyA/OnlyB [PLAN,
		// уточнения п. 8].
		return
	}
	e.emit(&ev)
}

// onFrame вызывается на каждый кадр потока после sync.onFrame, в том числе
// у объединённого потока (s.combined). Решает судьбу разрыва SeqNr,
// закрытого этим кадром (см. prpOnMACFrame).
func (p *prpStream) onFrame(e *Engine, s *stream, tr *frameTransition) {
	p.s = s
	if s.combined {
		return
	}
	brk := tr.Prev != nil && s.gap.event
	if m := s.mac; m != nil && m.prp.pending && m.prp.gapS == s && m.prp.gap.EndFrame == tr.Cur.Num {
		m.prp.gapDone, m.prp.gapBreak = true, brk
	}
	if len(p.hold) > 0 {
		p.release(e, tr.Cur.Num, brk)
	}
	if tr.Cur.HasRCT && !tr.Cur.LSDUOK {
		p.lsduBad++
	}
	e.prpP1Frame(s, tr)
	if s.src.LAN == LANOther {
		s.ks.prp.wrong++
	}
}

// release выдаёт задержанные разрывы SeqNr, закрытые кадрами потока до
// кадра num включительно; brk — переход на кадре num стал событием разрыва.
func (p *prpStream) release(e *Engine, num uint64, brk bool) {
	k := 0
	for ; k < len(p.hold) && p.hold[k].EndFrame <= num; k++ {
		if p.hold[k].EndFrame != num || !brk {
			e.prpSeqEmit(&p.hold[k])
		}
	}
	p.hold = p.hold[:copy(p.hold, p.hold[k:])]
}

// prpHoldFinish вызывается в Finish после завершения прогрева всех
// потоков: выдаёт разрывы SeqNr, кадр которых поток так и не провёл через
// dispatch.
func (e *Engine) prpHoldFinish() {
	for _, s := range e.order {
		for i := range s.prp.hold {
			e.prpSeqEmit(&s.prp.hold[i])
		}
		s.prp.hold = nil
	}
}

// prpFinish вызывается первым в Finish, до завершения прогрева потоков:
// очередь выпускается целиком, открытые серии закрываются по правилу
// конца захвата (см. начало файла).
func (e *Engine) prpFinish() {
	for _, ms := range e.prp.macs {
		e.prpGapFlush(ms)
	}
	for e.prp.pend.size() > 0 {
		e.prpReleaseHead()
	}
	w := e.cfg.PRPPairWindow.Nanoseconds()
	for _, s := range e.order {
		if !s.combined {
			continue
		}
		k := &s.ks.prp
		for miss := range k.miss {
			if r := &k.miss[miss]; r.open {
				if k.lan[miss].s.fs.lastTS > r.endTS+w {
					e.prpFlush(s.ks, miss)
				}
				r.open = false
			}
		}
	}
}

// keyLANs сводит маску LAN ключа к LANA, LANB, LANAB или LANOther.
func keyLANs(mask uint8) LAN {
	const a, b = 1 << LANA, 1 << LANB
	switch {
	case mask&(a|b) == a|b:
		return LANAB
	case mask&a != 0:
		return LANA
	case mask&b != 0:
		return LANB
	case mask&(1<<LANOther) != 0:
		return LANOther
	default:
		return LANNone
	}
}

// lanMetrics — метрики LAN по потоку этой LAN; s == nil — пустые.
func lanMetrics(s *stream) PRPLANMetrics {
	if s == nil {
		return PRPLANMetrics{}
	}
	m := PRPLANMetrics{Frames: s.frames, LSDUBad: s.prp.lsduBad}
	if s.mac != nil {
		m.SeqGaps, m.SeqLost = s.mac.prp.gaps, s.mac.prp.lost
	}
	return m
}

// fill заполняет метрики группы.
func (p *prpStream) fill(m *PRPMetrics) {
	s := p.s
	if s == nil || s.src.LAN == LANNone {
		return
	}
	k := &s.ks.prp
	m.RCT, m.LANs = true, keyLANs(s.ks.lans)
	if !s.combined {
		switch s.src.LAN {
		case LANA:
			m.A = lanMetrics(s)
		case LANB:
			m.B = lanMetrics(s)
		default:
			m.WrongLAN = s.frames
		}
		return
	}
	m.A, m.B = lanMetrics(k.lan[prpA].s), lanMetrics(k.lan[prpB].s)
	m.WrongLAN, m.Pairs = k.wrong, k.pairs
	m.OnlyA, m.OnlyB = k.only[prpA], k.only[prpB]
	if s.asdus > 0 {
		m.OneLANShare = float64(m.OnlyA+m.OnlyB) / float64(s.asdus)
	}
}
