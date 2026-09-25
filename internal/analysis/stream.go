package analysis

import (
	"bytes"
	"encoding/binary"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// channelSize — размер канала seqData: INT32 + quality [05, 2].
const channelSize = 8

// fileState — состояние входного файла (или псевдофайла объединённых
// потоков Engine.comb).
type fileState struct {
	idx  int // индекс файла; CombinedFile для Engine.comb
	info FileInfo

	frames, svFrames uint64
	// firstTS — метка первого кадра файла (для «первых 50 мс»); lastTS —
	// последнего, prevTS — предыдущего перед ним, maxTS — наибольшая.
	firstTS, lastTS, prevTS, maxTS int64
	backs                          uint64

	// streams — потоки файла в порядке создания (для доли потоков
	// в CAPTURE_LOSS).
	streams []*stream
	// warming — число потоков файла в прогреве; warmMin — наименьшая
	// метка первого кадра их буферов (для водяного знака).
	warming int
	warmMin int64

	// seek — индекс «время → смещение» (Options.SeekIndex).
	seek seekIndex

	// Состояния групп детекторов на уровне файла.
	counter counterFile //nolint:unused // заготовка группы, format_counter.go
	timing  timingFile  // timing.go
	cross   crossFile   // cross.go

	// role — роль файла по имени интерфейса (iface.go); у псевдофайла
	// объединённых потоков — RoleNone.
	role IfaceRole
}

// account учитывает кадр файла и сообщает, идёт ли его метка назад
// относительно предыдущего кадра файла (CAPTURE_TIME_BACK).
func (fs *fileState) account(ts int64) (back bool) {
	fs.frames++
	if fs.frames == 1 {
		fs.firstTS, fs.lastTS, fs.prevTS, fs.maxTS = ts, ts, ts, ts
		return false
	}
	back = ts < fs.lastTS
	if back {
		fs.backs++
	}
	fs.prevTS, fs.lastTS = fs.lastTS, ts
	fs.maxTS = max(fs.maxTS, ts)
	return back
}

// event строит событие уровня файла (без потока) на кадре cf.
func (fs *fileState) event(code Code, cf *capture.Frame) Event {
	return Event{
		Source:     Source{File: fs.idx},
		FrameFile:  fs.idx,
		Code:       code,
		Severity:   code.DefaultSeverity(),
		StartFrame: cf.Num, EndFrame: cf.Num,
		StartTS: cf.TS, EndTS: cf.TS,
		Count: 1,
	}
}

// streamID — ключ таблицы потоков: StreamKey с интернированным svID
// и источник. Все поля фиксированного размера: поиск без аллокаций.
type streamID struct {
	key  keyID
	file int32
	lan  LAN
}

// keyID — StreamKey с индексом интернированного svID.
type keyID struct {
	svid  uint32
	src   [6]byte
	dst   [6]byte
	appid uint16
	vid   uint16
}

// macID — ключ счётчика кадров источника: (Source, src MAC).
type macID struct {
	file int32
	lan  LAN
	src  [6]byte
}

// keyState — состояние ключа потока по всем источникам: сети, в которых он
// встречался, и объединённый поток A+B.
type keyState struct {
	key StreamKey
	// lans — битовая маска LAN (1 << LAN) источников ключа.
	lans uint8
	// comb — объединённый поток; создаёт Engine.combinedStream.
	comb *stream
	// prio — VLAN priority первого кадра ключа (−1 без тега): для
	// объединённого потока.
	prio int8

	prp prpKey //nolint:unused // заготовка группы, prp.go
}

// bothLANs сообщает, что ключ встречался и в LAN A, и в LAN B (в одном
// файле или в паре файлов): для него строится объединённый поток.
func (ks *keyState) bothLANs() bool {
	const ab = 1<<LANA | 1<<LANB
	return ks.lans&ab == ab
}

// macState — счётчик кадров с RCT одного src MAC в одном источнике
// (Source, src MAC). SeqNr PRP растёт на кадр для src MAC [05, 6.1],
// а у одного MAC бывает несколько svID [05, 11.1].
type macState struct {
	id macID
	// n — число принятых кадров MAC с RCT, в том числе не SV (кадр
	// с несколькими сериями svID считается один раз).
	n uint64
	// lastSeq — SeqNr последнего кадра, lastNum — его номер; has — был
	// хотя бы один кадр.
	lastSeq uint16
	lastNum uint64
	has     bool

	prp prpMAC //nolint:unused // заготовка группы, prp.go
}

// frameObs — наблюдение кадра потока: компактная выжимка, которую хранит
// буфер прогрева и получают детекторы. Детекторы не видят decode.Frame:
// всё, что им нужно, должно быть в frameObs и asduObs.
type frameObs struct {
	Num uint64 // номер кадра в файле File
	TS  int64  // метка захвата, нс Unix
	// MacN — порядковый номер кадра среди кадров с RCT того же
	// (Source, src MAC), с 1; 0 — без RCT.
	MacN uint64
	File int32 // индекс файла кадра (и у кадров объединённого потока)
	Seq  uint16
	// NoASDU — число ASDU этого потока в кадре (валидных и невалидных
	// с тем же svID); валидные переданы отдельно срезом asduObs.
	NoASDU uint16
	// HdrNoASDU — поле noASDU заголовка кадра.
	HdrNoASDU uint16
	LAN       LAN
	HasRCT    bool
	LSDUOK    bool // LSDUsize RCT верный
	Simulate  bool
	// Back — метка кадра меньше предыдущей метки файла (CAPTURE_TIME_BACK)
	// или предыдущего кадра потока: отрицательный dt и завышенный dt
	// следующего перехода другим детекторам не использовать [02, 3.4].
	Back bool

	// first и nValid — положение ASDU кадра в буфере прогрева.
	first  int32
	nValid int32

	// LanID — LanId RCT (полубайт), LSDU и LSDUExp — LSDUsize трейлера
	// и ожидаемое значение [05, 6.1] (PRP_WRONG_LAN, PRP_LSDU_BAD).
	LanID uint8
	// Quality — признаки quality ASDU серии (SeriesQ*, объединение по
	// ASDU и каналам) для ряда state; ставит группа датасета.
	Quality uint8
	LSDU    uint16
	LSDUExp uint16
}

// setRCT заполняет поля RCT из разбора кадра.
func (o *frameObs) setRCT(p *decode.PRP) {
	if p.Present {
		o.HasRCT, o.Seq, o.LSDUOK = true, p.SeqNr, p.LSDUOK
		o.LanID, o.LSDU = p.LanID, p.LSDUSize
		o.LSDUExp = uint16(min(max(p.LSDUExpected, 0), 0xFFFF)) //nolint:gosec // ограничено
	}
}

// asduObs — наблюдение валидного ASDU.
type asduObs struct {
	ConfRev  uint32
	SmpCnt   uint16
	SmpRate  uint16
	SmpMod   uint16
	Channels uint16 // каналов seqData (по 8 байт)
	Tags     decode.TagSet
	SmpSynch uint8
	// SmpModLen — длина поля smpMod: 0 — нет, 1 или 2 байта.
	SmpModLen uint8
	// GmIdentity — поле gmIdentity (EUI-64 big-endian), если есть тег
	// 0x89 (Tags) [05, 4].
	GmIdentity uint64
}

// HasSmpRate сообщает, передано ли поле smpRate.
func (a *asduObs) HasSmpRate() bool { return a.Tags.Has(0x86) }

// frameTransition — переход кадров потока prev→cur, который получают
// детекторы в dispatch.
//
// seqGap: для кадров с RCT одного файла и одной LAN
//
//	SeqGap = int16((Cur.Seq − Prev.Seq) − (Cur.MacN − Prev.MacN))  (mod 2¹⁶)
//
// то есть число кадров этого src MAC, отправленных между Prev и Cur (SeqNr
// израсходован), но отсутствующих в захвате. Норма 0 — и при одном svID,
// и при нескольких svID одного MAC; потеря N кадров MAC в сети даёт N;
// пауза публикации (SeqNr не расходуется) — 0; дубль — отрицательное
// значение. Результат приводится к [−32768, 32767] (окно 16-битного
// счётчика [05, 6.1]).
type frameTransition struct {
	// Prev — предыдущий кадр потока, nil — Cur первый.
	Prev *frameObs
	Cur  *frameObs
	// PrevASDU — последний ASDU Prev (nil при Prev == nil).
	PrevASDU *asduObs
	// ASDUs — валидные ASDU Cur в порядке кадра, не пустой.
	ASDUs []asduObs

	// Dt = Cur.TS − Prev.TS, нс; может быть ≤ 0 (Cur.Back).
	Dt int64
	// FrameDt — номинальный интервал кадров Δt_frame = NoASDU / частота,
	// нс [02, 3.3]; NoASDU — Cur.NoASDU.
	FrameDt int64
	NoASDU  int
	// CntStep = (ASDUs[0].SmpCnt − PrevASDU.SmpCnt) mod частота; норма 1.
	CntStep int
	// SeqGap — см. выше; HasSeq — определён (оба кадра с RCT, один файл
	// и одна LAN).
	SeqGap int32
	HasSeq bool
}

// event строит событие перехода: начало — Prev (или Cur), конец — Cur;
// заполнены Dt и SeqGap.
func (tr *frameTransition) event(s *stream, code Code) Event {
	ev := s.event(code, tr.Prev, tr.Cur)
	ev.Dt = tr.Dt
	if tr.HasSeq {
		ev.SeqGap = tr.SeqGap
	}
	return ev
}

// stream — поток по одному источнику (или объединённый A+B).
type stream struct {
	key StreamKey
	src Source
	ks  *keyState
	fs  *fileState
	// mac — счётчик кадров src MAC источника; nil без RCT и у объединённого.
	mac      *macState
	combined bool

	frames, asdus   uint64
	noASDU          int // NoASDU первого кадра
	firstTS, lastTS int64
	// prio — VLAN priority первого тега при создании потока, −1 без тега.
	prio int8
	// zeros — моменты smpCnt = 0 [02, 3.5].
	zeros SmpCntZeros

	// Частота [02, 3.3]: до конца прогрева rate = 0.
	rate         int
	rateBy       RateSource
	rateEst      float64
	rateFlags    RateFlags
	rateMismatch bool
	maxCnt       int
	// rateConfirm — частота привязана к таблице по медиане и ждёт
	// подтверждения переносом (RateConfirmed).
	rateConfirm bool

	warming bool
	warm    warmState

	// series — корзины рядов (Options.Series), nil — ряды не строятся.
	series *seriesBuilder

	// Последний кадр и ASDU, прошедшие dispatch.
	prevFrame frameObs
	prevASDU  asduObs
	hasPrev   bool
	// tr — переход текущего кадра dispatch (действителен до его возврата).
	tr frameTransition

	// Состояния групп детекторов на уровне потока.
	counter counterStream // format_counter.go
	gap     gapStream     // gap.go
	timing  timingStream  // timing.go
	sync    syncStream    // sync.go
	prp     prpStream     // prp.go
	phase   phaseStream   // phase.go
	capture captureStream // cross.go
	dataset datasetStream // dataset.go
	ident   identStream   // identity.go
}

// event строит событие потока с кадрами начала from и конца to (from == nil
// — событие одного кадра to) и серьёзностью по умолчанию; файл и LAN
// кадра — из from.
func (s *stream) event(code Code, from, to *frameObs) Event {
	if from == nil {
		from = to
	}
	return Event{
		Stream:     s.key,
		Source:     s.src,
		FrameFile:  int(from.File),
		FrameLAN:   from.LAN,
		Code:       code,
		Severity:   code.DefaultSeverity(),
		StartFrame: from.Num, EndFrame: to.Num,
		StartTS: from.TS, EndTS: to.TS,
		Count: 1,
	}
}

// frameDt возвращает Δt_frame = noASDU / частота в нс [02, 3.3].
func (s *stream) frameDt(noASDU int) int64 {
	if s.rate <= 0 {
		return 0
	}
	return int64(noASDU) * 1e9 / int64(s.rate)
}

// lanOf определяет LAN кадра по RCT.
func lanOf(df *decode.Frame) LAN {
	if !df.PRP.Present {
		return LANNone
	}
	switch df.PRP.LanID {
	case 0xA:
		return LANA
	case 0xB:
		return LANB
	default:
		return LANOther
	}
}

// vidOf возвращает VLAN ID первого тега или NoVLAN.
func vidOf(df *decode.Frame) uint16 {
	if v, ok := df.VID(); ok {
		return v
	}
	return NoVLAN
}

// intern возвращает индекс svID; строка создаётся один раз на svID.
// Поиск m[string(b)] не аллоцирует.
func (e *Engine) intern(b []byte) uint32 {
	if i, ok := e.svidIdx[string(b)]; ok {
		return i
	}
	i := uint32(len(e.svidNames)) //nolint:gosec // svID меньше 2³²
	s := string(b)
	e.svidIdx[s] = i
	e.svidNames = append(e.svidNames, s)
	return i
}

// streamOf находит или создаёт поток кадра df с данным svID в источнике src.
func (e *Engine) streamOf(fs *fileState, src Source, df *decode.Frame, svid []byte) *stream {
	id := streamID{
		key: keyID{
			svid:  e.intern(svid),
			src:   df.Src,
			dst:   df.Dst,
			appid: df.APPID,
			vid:   vidOf(df),
		},
		file: int32(src.File), //nolint:gosec // индекс файла мал
		lan:  src.LAN,
	}
	if s, ok := e.streams[id]; ok {
		return s
	}
	prio := prioOf(df)
	ks := e.keyOf(id.key, prio)
	ks.lans |= 1 << src.LAN
	s := &stream{key: ks.key, src: src, ks: ks, fs: fs, warming: true, prio: prio}
	if e.opts.Series {
		s.series = &seriesBuilder{}
	}
	if src.LAN != LANNone {
		s.mac = e.macOf(src, df.Src)
	}
	e.streams[id] = s
	e.order = append(e.order, s)
	fs.streams = append(fs.streams, s)
	return s
}

// prioOf возвращает VLAN priority первого тега или −1 без тега.
func prioOf(df *decode.Frame) int8 {
	if df.NVLAN == 0 {
		return -1
	}
	return int8(df.VLANs[0].Priority) //nolint:gosec // priority 3 бита
}

// keyOf находит или создаёт состояние ключа потока; prio — VLAN priority
// кадра, создающего ключ.
func (e *Engine) keyOf(k keyID, prio int8) *keyState {
	if ks, ok := e.keys[k]; ok {
		return ks
	}
	ks := &keyState{prio: prio, key: StreamKey{
		SvID:  e.svidNames[k.svid],
		Src:   k.src,
		APPID: k.appid,
		Dst:   k.dst,
		VID:   k.vid,
	}}
	e.keys[k] = ks
	return ks
}

// macOf находит или создаёт счётчик кадров (Source, src MAC).
func (e *Engine) macOf(src Source, mac [6]byte) *macState {
	id := macID{file: int32(src.File), lan: src.LAN, src: mac} //nolint:gosec // индекс файла мал
	if ms, ok := e.macs[id]; ok {
		return ms
	}
	ms := &macState{id: id}
	e.macs[id] = ms
	return ms
}

// combinedStream возвращает объединённый поток A+B ключа, создавая его при
// первом вызове (Source{CombinedFile, LANAB}). Вызывает группа PRP.
func (e *Engine) combinedStream(ks *keyState) *stream {
	if ks.comb != nil {
		return ks.comb
	}
	s := &stream{
		key:      ks.key,
		src:      Source{File: CombinedFile, LAN: LANAB},
		ks:       ks,
		fs:       &e.comb,
		combined: true,
		warming:  true,
		prio:     ks.prio,
	}
	if e.opts.Series {
		s.series = &seriesBuilder{}
	}
	ks.comb = s
	e.order = append(e.order, s)
	e.comb.streams = append(e.comb.streams, s)
	return s
}

// buildObs строит наблюдение серии ASDU с данным svID, начиная с df.ASDUs[*i],
// и сдвигает *i за серию. Серия кончается на валидном ASDU с другим svID;
// невалидные ASDU с тем же svID учитываются в NoASDU, с другим —
// пропускаются. Валидные ASDU — в e.asdus.
func (e *Engine) buildObs(cf *capture.Frame, df *decode.Frame, svid []byte, i *int, back bool) *frameObs {
	e.obs = frameObs{
		Num:       cf.Num,
		TS:        cf.TS,
		File:      int32(max(cf.Source, 0)), //nolint:gosec // индекс файла мал
		HdrNoASDU: uint16(min(max(df.NoASDU, 0), 0xFFFF)),
		LAN:       lanOf(df),
		Simulate:  df.Simulate,
		Back:      back,
	}
	e.obs.setRCT(&df.PRP)
	e.asdus = e.asdus[:0]
	n := 0
	for ; *i < len(df.ASDUs); *i++ {
		a := &df.ASDUs[*i]
		same := bytes.Equal(a.SvID, svid)
		if !a.Valid {
			if same {
				n++
			}
			continue
		}
		if !same {
			break
		}
		n++
		e.asdus = append(e.asdus, asduObs{
			ConfRev:   a.ConfRev,
			SmpCnt:    a.SmpCnt,
			SmpRate:   a.SmpRate,
			SmpMod:    a.SmpMod,
			Channels:  uint16(min(len(a.SeqData)/channelSize, 0xFFFF)), //nolint:gosec // ограничено
			Tags:      a.Tags,
			SmpSynch:  a.SmpSynch,
			SmpModLen: a.SmpModLen,
		})
		if len(a.GmIdentity) == 8 {
			e.asdus[len(e.asdus)-1].GmIdentity = binary.BigEndian.Uint64(a.GmIdentity)
		}
	}
	e.obs.NoASDU = uint16(min(n, 0xFFFF)) //nolint:gosec // ограничено
	return &e.obs
}

// macFrame учитывает кадр с RCT в счётчике (Source, src MAC): вызывает
// хук группы PRP с числом пропущенных SeqNr между соседними кадрами MAC
// и увеличивает счётчик. s — поток первой серии кадра (nil, если в кадре
// нет валидных ASDU).
func (e *Engine) macFrame(ms *macState, s *stream, fr *frameObs) {
	var lost int32
	if ms.has {
		lost = int32(int16(fr.Seq - ms.lastSeq - 1)) //nolint:gosec // знаковое окно 16 бит
	}
	e.prpOnMACFrame(ms, s, fr, lost)
	ms.n++
	ms.lastSeq, ms.lastNum, ms.has = fr.Seq, fr.Num, true
}

// feedStream отдаёт наблюдение кадра потоку: в прогреве — в буфер (по
// окончании прогрева буфер прогоняется через dispatch), после — сразу
// в dispatch. fr и asdus после возврата не используются. Группа PRP
// вызывает его для объединённого потока.
func (e *Engine) feedStream(s *stream, fr *frameObs, asdus []asduObs) {
	if len(asdus) == 0 {
		return
	}
	s.frames++
	s.asdus += uint64(len(asdus))
	if s.frames == 1 {
		s.firstTS = fr.TS
		s.noASDU = int(fr.NoASDU)
	}
	s.lastTS = fr.TS
	if s.combined {
		s.fs.account(fr.TS)
	}
	if s.warming {
		if e.warmAppend(s, fr, asdus) {
			e.endWarmup(s)
		}
		return
	}
	e.dispatch(s, fr, asdus)
}

// dispatch прогоняет кадр потока через детекторы после вывода частоты
// в фиксированном порядке: counter.onFrame → counter.onASDU (каждый ASDU,
// prev — предыдущий ASDU потока) → gap.onTransition и timing.onTransition
// (только при наличии предыдущего кадра) → sync.onFrame → prp.onFrame →
// phase.onFrame → ident.onFrame.
func (e *Engine) dispatch(s *stream, fr *frameObs, asdus []asduObs) {
	// Переход хранится в потоке: указатель на него уходит в хуки, и на
	// стеке он бы убегал в кучу.
	s.tr = s.transition(fr, asdus)
	tr := &s.tr
	s.counter.onFrame(e, s, tr)
	prev := tr.PrevASDU
	for k := range asdus {
		s.counter.onASDU(e, s, fr, prev, &asdus[k])
		prev = &asdus[k]
		if asdus[k].SmpCnt == 0 {
			s.zeros.Add(fr.TS, SmpCntZerosMax)
		}
	}
	if tr.Prev != nil {
		s.gap.onTransition(e, s, tr)
		s.timing.onTransition(e, s, tr)
	}
	s.sync.onFrame(e, s, tr)
	s.prp.onFrame(e, s, tr)
	s.phase.onFrame(e, s, tr)
	s.ident.onFrame(e, s, tr)
	if e.spy != nil {
		e.spy(s, tr)
	}
	if s.series != nil {
		s.series.frame(s, tr)
	}
	if s.rateConfirm {
		s.confirmRate(tr)
	}
	s.prevFrame = *fr
	s.prevASDU = asdus[len(asdus)-1]
	s.hasPrev = true
}

// transition строит переход от последнего кадра потока к fr.
func (s *stream) transition(fr *frameObs, asdus []asduObs) frameTransition {
	tr := frameTransition{
		Cur:     fr,
		ASDUs:   asdus,
		NoASDU:  int(fr.NoASDU),
		FrameDt: s.frameDt(int(fr.NoASDU)),
	}
	if !s.hasPrev {
		return tr
	}
	p := &s.prevFrame
	tr.Prev, tr.PrevASDU = p, &s.prevASDU
	tr.Dt = fr.TS - p.TS
	if tr.Dt < 0 {
		// Метка назад в потоке без отката метки файла: копия другой LAN
		// того же файла идёт следом за откатившейся копией.
		fr.Back = true
	}
	tr.CntStep = modStep(int(asdus[0].SmpCnt), int(s.prevASDU.SmpCnt), s.rate)
	if p.HasRCT && fr.HasRCT && p.File == fr.File && p.LAN == fr.LAN {
		tr.HasSeq = true
		tr.SeqGap = seqGap(p, fr)
	}
	return tr
}

// seqGap — число кадров MAC между prev и cur, отсутствующих в захвате
// (см. frameTransition).
func seqGap(prev, cur *frameObs) int32 {
	return int32(int16(cur.Seq - prev.Seq - uint16(cur.MacN-prev.MacN))) //nolint:gosec // вычет по модулю 2¹⁶
}

// modStep возвращает (cur − prev) mod m в [0, m); при m ≤ 0 — cur − prev.
func modStep(cur, prev, m int) int {
	d := cur - prev
	if m <= 0 {
		return d
	}
	d %= m
	if d < 0 {
		d += m
	}
	return d
}
