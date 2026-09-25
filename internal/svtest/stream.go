package svtest

import (
	"cmp"
	"encoding/binary"
	"hash/crc32"
	"math"
	"math/rand/v2"
	"slices"
	"time"
)

// Epoch — граница секунды по умолчанию для синтетических потоков
// (2022-11-01 00:00:00 UTC), в нс Unix.
const Epoch int64 = 1667260800_000000000

// StreamConfig задаёт синтетический поток.
//
// Время отсчёта с абсолютным номером k (от начала потока):
//
//	t(k) = Epoch + (StartSmpCnt + k)·1e9/Rate + Delay
//
// Кадр несёт NoASDU отсчётов подряд и получает время своего последнего
// отсчёта плюс джиттер. Поэтому фаза smpCnt = 0 относительно часов захвата
// φ = Delay mod 1 с [05, 11.5]; smpCnt = (StartSmpCnt + k) mod Rate.
type StreamConfig struct {
	SvID     string
	Src, Dst MAC // нулевой Dst — DstMAC, нулевой Src — SrcMAC
	APPID    uint16
	VLANs    []VLAN

	Rate     int // отсчётов в секунду
	NoASDU   int // ASDU в кадре
	Channels int // каналов в seqData
	SmpSynch uint8
	ConfRev  uint32

	Epoch       int64 // 0 — константа Epoch
	StartSmpCnt int
	Delay       time.Duration // задержка MU + сети, определяет φ
	// Frames — число кадров потока (без учёта дефектов).
	Frames int
	// Jitter — амплитуда равномерного джиттера метки кадра ±Jitter;
	// метки внутри потока остаются неубывающими.
	Jitter time.Duration
	Seed   int64

	// PRP — дублирование по LAN; nil — кадры без RCT.
	PRP *PRPConfig
	// Signal — значения каналов по времени измерения: t — секунды от Epoch
	// по номеру отсчёта (StartSmpCnt + k)/Rate, без Delay и без сдвига
	// smpCnt дефектом DefectSmpCntBack (MU меряет в тот же момент, но
	// метит отсчёт другим smpCnt); c — канал с 0. nil — постоянный
	// датасет SeqData. Quality берётся из датасета (DefectQuality).
	Signal func(t float64, c int) int32
	// Template — шаблон кадра (поля, которые StreamConfig не задаёт:
	// Simulate, HSR, FCS, Padding, опциональные поля ASDU). ASDUs шаблона
	// игнорируются, кроме первого: он служит шаблоном каждого ASDU.
	Template *Frame
}

// PRPConfig задаёт трейлер RCT потока.
type PRPConfig struct {
	Lans     []uint8 // например {LanA} для eth0 или {LanA, LanB}
	SeqStart uint16
	// LanSkew — задержка копии LAN B относительно LAN A.
	LanSkew time.Duration
	// PRP0 — трейлер PRP-0 (4 байта без суффикса) вместо PRP-1 [05, 6.1];
	// ToLRE и SplitPRP снимают только RCT PRP-1.
	PRP0 bool
}

// DefectKind — вид внедряемого дефекта.
type DefectKind uint8

// Виды дефектов. At — индекс кадра потока (с 0) до внедрения дефектов.
const (
	// DefectLoss — кадры [At, At+N) отправлены (SeqNr израсходован),
	// но потеряны в сети; при Lan ≠ 0 — только в этой LAN.
	DefectLoss DefectKind = iota + 1
	// DefectPause — MU не публикует отсчёты в течение Dur начиная с кадра At:
	// smpCnt идёт дальше по времени, SeqNr не расходуется [05, 11.3].
	DefectPause
	// DefectDuplicate — кадр At повторён через Dur (по умолчанию 27 мкс)
	// с тем же SeqNr.
	DefectDuplicate
	// DefectReorder — кадры At и At+1 меняются местами (метки остаются по порядку).
	DefectReorder
	// DefectSmpCntBack — начиная с кадра At smpCnt уменьшается на N
	// (N = 0 и Value ≥ 0 — перезапуск MU: smpCnt становится Value).
	DefectSmpCntBack
	// DefectSmpSynch — начиная с кадра At smpSynch = Value.
	DefectSmpSynch
	// DefectConfRev — начиная с кадра At confRev = Value.
	DefectConfRev
	// DefectTimeBack — метка кадра At уменьшена на Dur (часы захвата).
	DefectTimeBack
	// DefectPhaseShift — начиная с кадра At Delay увеличивается на Dur.
	DefectPhaseShift
	// DefectQuality — начиная с кадра At quality канала N (с 0; N < 0 — всех
	// каналов) равно Value [05, 2.1].
	DefectQuality
	// DefectChannels — начиная с кадра At в seqData Value каналов (quality
	// новых каналов — 0, заданные DefectQuality сохраняются).
	DefectChannels
)

// Defect — дефект, внедряемый в поток.
type Defect struct {
	Kind  DefectKind
	At    int
	N     int
	Value int
	Dur   time.Duration
	Lan   uint8
}

// Packet — кадр, готовый к записи в дамп.
type Packet struct {
	TS    int64 // нс Unix
	Data  []byte
	Iface int    // интерфейс pcapng
	Lan   uint8  // LAN копии (0 — без PRP)
	Seq   uint16 // PRP SeqNr
	// Stream — индекс потока в Mix; Index — индекс кадра потока до дефектов.
	Stream, Index int
	// Dup — копия, внедрённая DefectDuplicate (а не копия другой LAN).
	Dup bool
}

// Значения StreamConfig по умолчанию (9-2LE MSVCB01 [05, 2]).
const (
	defaultRate     = 4000
	defaultChannels = 8
	// defaultDupDelay — интервал дубля, как у утечки дубля в prp0 [05, 11.2].
	defaultDupDelay = 27 * time.Microsecond
	// jitterStream — второе слово состояния PCG; первое — StreamConfig.Seed.
	jitterStream = 0x5356_7465_7374 // "SVtest"
)

// StreamLE возвращает типовой поток объектов из [05, 11.1]: адреса DstMAC
// и SrcMAC (заданы явно, чтобы их можно было менять побайтно), 9-2LE, 4000 отсч./с,
// noASDU 1, 8 каналов, VLAN priority 4 VID 0, APPID 0x4000, smpSynch 1,
// confRev 1, дублирование по LAN A и B (SeqNr с 0, без сдвига LAN B).
func StreamLE(svID string, frames int) StreamConfig {
	return StreamConfig{
		SvID:     svID,
		Src:      SrcMAC,
		Dst:      DstMAC,
		APPID:    0x4000,
		VLANs:    []VLAN{{Priority: 4}},
		Rate:     defaultRate,
		NoASDU:   1,
		Channels: defaultChannels,
		SmpSynch: 1,
		ConfRev:  1,
		Frames:   frames,
		PRP:      &PRPConfig{Lans: []uint8{LanA, LanB}},
	}
}

// Generate строит кадры потока с внедрёнными дефектами, упорядоченные по времени.
//
// Нулевые Rate, NoASDU и Channels означают 4000, 1 и 8; нулевые Dst и Src —
// DstMAC и SrcMAC. Если Channels = 0 и у ASDU шаблона задан SeqData, берётся он.
// Нулевые Length и NoASDU шаблона означают верные значения (как −1). HSR SeqNr
// шаблона увеличивается на Packet.Index.
//
// Дефекты источника (Pause, SmpCntBack, SmpSynch, ConfRev, PhaseShift,
// Quality, Channels) действуют на все LAN; датасет после Quality и Channels
// — SeqData(n) с заданными quality; сетевые (Loss, Duplicate, Reorder, TimeBack) — на LAN
// Defect.Lan, а при Lan = 0 — на все. Пауза пропускает round(Dur / период
// кадра) кадров. Loss с N ≤ 0 теряет один кадр.
func Generate(cfg StreamConfig, defects ...Defect) []Packet {
	cfg = normalize(cfg)
	src := sourceFrames(&cfg, defects)
	enc := newEncoder(&cfg)

	lans := []uint8{0}
	if cfg.PRP != nil && len(cfg.PRP.Lans) > 0 {
		lans = cfg.PRP.Lans
	}
	items := make([]item, 0, len(src)*len(lans))
	for _, lan := range lans {
		var skew int64
		if lan == LanB {
			skew = cfg.PRP.LanSkew.Nanoseconds()
		}
		pkts := make([]Packet, len(src))
		for i := range src {
			seq := uint16(0)
			if lan != 0 {
				seq = cfg.PRP.SeqStart + uint16(i&0xFFFF)
			}
			pkts[i] = Packet{
				TS:    src[i].ts + skew,
				Data:  enc.encode(i, &src[i], lan, seq),
				Lan:   lan,
				Seq:   seq,
				Index: i,
			}
		}
		items = applyNetwork(items, pkts, lan, defects)
	}

	// Сортировка по меткам до TimeBack: кадр с меткой назад остаётся на месте.
	slices.SortStableFunc(items, func(a, b item) int { return cmp.Compare(a.TS, b.TS) })
	out := make([]Packet, len(items))
	for i, it := range items {
		out[i] = it.Packet
		out[i].TS -= it.back
	}
	return out
}

func normalize(cfg StreamConfig) StreamConfig {
	if cfg.Rate <= 0 {
		cfg.Rate = defaultRate
	}
	if cfg.NoASDU <= 0 {
		cfg.NoASDU = 1
	}
	if cfg.Epoch == 0 {
		cfg.Epoch = Epoch
	}
	if cfg.Dst == (MAC{}) {
		cfg.Dst = DstMAC
	}
	if cfg.Src == (MAC{}) {
		cfg.Src = SrcMAC
	}
	cfg.Frames = max(cfg.Frames, 0)
	return cfg
}

// srcFrame — кадр в том виде, в каком его публикует MU.
type srcFrame struct {
	ts       int64 // метка захвата с джиттером
	smpCnt   int   // smpCnt первого ASDU до взятия по модулю Rate
	sample   int   // номер отсчёта первого ASDU по времени (без cntOff)
	smpSynch uint8
	confRev  uint32
	// seqData — датасет кадра, nil — датасет шаблона.
	seqData []byte
}

// sourceState — состояние MU, меняемое дефектами источника.
type sourceState struct {
	skip     int   // кадров, пропущенных паузами
	cntOff   int   // сдвиг smpCnt относительно номера отсчёта
	delay    int64 // задержка MU + сети, нс
	smpSynch uint8
	confRev  uint32
	// channels — каналов датасета (0 — как в шаблоне), quality — quality
	// каналов по номеру; seqData — датасет, общий для кадров до следующего
	// дефекта датасета (nil — шаблона).
	channels int
	quality  map[int]uint32
	qualAll  *uint32
	seqData  []byte
}

// dataset пересобирает датасет по числу каналов n и quality дефектов.
func (st *sourceState) dataset(n int) {
	st.seqData = SeqData(n)
	for c := range n {
		q, ok := st.quality[c]
		if !ok && st.qualAll != nil {
			q, ok = *st.qualAll, true
		}
		if ok {
			SetQuality(st.seqData, c, q)
		}
	}
}

func (st *sourceState) apply(cfg *StreamConfig, d *Defect, i int) {
	switch d.Kind {
	case DefectPause:
		// Кадров за Dur с округлением до ближайшего.
		frameNs := int64(cfg.NoASDU) * 1e9
		if m := (d.Dur.Nanoseconds()*int64(cfg.Rate) + frameNs/2) / frameNs; m > 0 {
			st.skip += int(m)
		}
	case DefectSmpCntBack:
		switch {
		case d.N != 0:
			st.cntOff -= d.N
		case d.Value >= 0:
			// Перезапуск MU: первый ASDU кадра i получает smpCnt = Value.
			st.cntOff = d.Value - cfg.StartSmpCnt - (i+st.skip)*cfg.NoASDU
		}
	case DefectSmpSynch:
		st.smpSynch = uint8(d.Value & 0xFF)
	case DefectConfRev:
		st.confRev = uint32(d.Value & 0xFFFF_FFFF)
	case DefectPhaseShift:
		st.delay += d.Dur.Nanoseconds()
	case DefectQuality:
		q := uint32(d.Value & 0xFFFF_FFFF) //nolint:gosec // 32 бита quality
		if d.N < 0 {
			st.qualAll, st.quality = &q, nil
		} else {
			if st.quality == nil {
				st.quality = make(map[int]uint32)
			}
			st.quality[d.N] = q
		}
		st.dataset(st.datasetChannels(cfg))
	case DefectChannels:
		st.channels = d.Value
		st.dataset(d.Value)
	default:
		// Сетевые дефекты применяются в applyNetwork.
	}
}

// datasetChannels — текущее число каналов датасета.
func (st *sourceState) datasetChannels(cfg *StreamConfig) int {
	switch {
	case st.channels > 0:
		return st.channels
	case cfg.Channels > 0:
		return cfg.Channels
	case cfg.Template != nil && len(cfg.Template.ASDUs) > 0 && cfg.Template.ASDUs[0].SeqData != nil:
		return len(cfg.Template.ASDUs[0].SeqData) / channelSize
	default:
		return defaultChannels
	}
}

// sourceFrames строит кадры MU по модели времени StreamConfig с дефектами
// источника и джиттером.
func sourceFrames(cfg *StreamConfig, defects []Defect) []srcFrame {
	ds := slices.Clone(defects)
	slices.SortStableFunc(ds, func(a, b Defect) int { return cmp.Compare(a.At, b.At) })
	rng := rand.New(rand.NewPCG(uint64(cfg.Seed), jitterStream)) //nolint:gosec // тестовые данные
	jitter := cfg.Jitter.Nanoseconds()

	st := sourceState{delay: cfg.Delay.Nanoseconds(), smpSynch: cfg.SmpSynch, confRev: cfg.ConfRev}
	out := make([]srcFrame, cfg.Frames)
	prev := int64(math.MinInt64)
	d := 0
	for i := range out {
		for ; d < len(ds) && ds[d].At <= i; d++ {
			st.apply(cfg, &ds[d], i)
		}
		k0 := (i + st.skip) * cfg.NoASDU
		last := int64(cfg.StartSmpCnt + k0 + cfg.NoASDU - 1)
		ts := cfg.Epoch + last*1e9/int64(cfg.Rate) + st.delay
		if jitter > 0 {
			ts += rng.Int64N(2*jitter+1) - jitter
		}
		ts = max(ts, prev) // метки внутри потока не убывают
		prev = ts
		out[i] = srcFrame{
			ts:       ts,
			smpCnt:   cfg.StartSmpCnt + k0 + st.cntOff,
			sample:   cfg.StartSmpCnt + k0,
			smpSynch: st.smpSynch,
			confRev:  st.confRev,
			seqData:  st.seqData,
		}
	}
	return out
}

// encoder собирает кадры потока по шаблону.
type encoder struct {
	rate int
	// signal — значения каналов (StreamConfig.Signal), bufs — датасеты
	// ASDU кадра при signal ≠ nil.
	signal func(t float64, c int) int32
	bufs   [][]byte
	frame  Frame
	asdu   ASDU
	asdus  []ASDU
	hsr    HSR
	prp    PRP
	prp0   bool // RCT PRP-0 (PRPConfig.PRP0)
}

func newEncoder(cfg *StreamConfig) *encoder {
	e := &encoder{rate: cfg.Rate, signal: cfg.Signal, prp0: cfg.PRP != nil && cfg.PRP.PRP0}
	if cfg.Template != nil {
		e.frame = *cfg.Template
	}
	if len(e.frame.ASDUs) > 0 {
		e.asdu = e.frame.ASDUs[0]
	}
	if e.frame.Length == 0 {
		e.frame.Length = -1
	}
	if e.frame.NoASDU == 0 {
		e.frame.NoASDU = -1
	}
	e.frame.Dst, e.frame.Src = cfg.Dst, cfg.Src
	e.frame.APPID = cfg.APPID
	e.frame.VLANs = cfg.VLANs
	e.frame.PRP = nil
	if e.frame.HSR != nil {
		e.hsr = *e.frame.HSR
		e.frame.HSR = &HSR{}
	}
	e.asdu.SvID = cfg.SvID
	switch {
	case cfg.Channels > 0:
		e.asdu.SeqData = SeqData(cfg.Channels)
	case e.asdu.SeqData == nil:
		e.asdu.SeqData = SeqData(defaultChannels)
	}
	e.asdus = make([]ASDU, cfg.NoASDU)
	e.frame.ASDUs = e.asdus
	if e.signal != nil {
		e.bufs = make([][]byte, cfg.NoASDU)
	}
	return e
}

func (e *encoder) encode(i int, sf *srcFrame, lan uint8, seq uint16) []byte {
	for j := range e.asdus {
		a := e.asdu
		a.SmpCnt = uint16(mod(sf.smpCnt+j, e.rate) & 0xFFFF)
		a.SmpSynch = sf.smpSynch
		a.ConfRev = sf.confRev
		if sf.seqData != nil {
			a.SeqData = sf.seqData
		}
		if e.signal != nil {
			a.SeqData = e.values(j, a.SeqData, float64(sf.sample+j)/float64(e.rate))
		}
		e.asdus[j] = a
	}
	if e.frame.HSR != nil {
		*e.frame.HSR = e.hsr
		e.frame.HSR.SeqNr += uint16(i & 0xFFFF)
	}
	e.frame.PRP = nil
	if lan != 0 {
		e.prp = PRP{SeqNr: seq, LanID: lan, LSDUSize: -1, PRP0: e.prp0}
		e.frame.PRP = &e.prp
	}
	return e.frame.Encode()
}

// values — датасет ASDU j: quality из base, значения — signal(t, c).
func (e *encoder) values(j int, base []byte, t float64) []byte {
	e.bufs[j] = append(e.bufs[j][:0], base...)
	b := e.bufs[j]
	for c := range len(b) / channelSize {
		binary.BigEndian.PutUint32(b[c*channelSize:], uint32(e.signal(t, c))) //nolint:gosec // дополнительный код INT32
	}
	return b
}

// mod — остаток от деления, неотрицательный при m > 0.
func mod(x, m int) int {
	return (x%m + m) % m
}

// item — кадр до применения TimeBack: сортировка идёт по TS, back вычитается
// после неё.
type item struct {
	Packet
	back int64
}

func lanMatch(d *Defect, lan uint8) bool {
	return d.Lan == 0 || d.Lan == lan
}

// applyNetwork внедряет сетевые дефекты в копии одной LAN (pkts[i] — кадр i)
// и дописывает результат к items.
func applyNetwork(items []item, pkts []Packet, lan uint8, defects []Defect) []item {
	n := len(pkts)
	drop := make([]bool, n)
	back := make([]int64, n)
	dups := make(map[int][]time.Duration)
	for k := range defects {
		d := &defects[k]
		if !lanMatch(d, lan) || d.At < 0 || d.At >= n {
			continue
		}
		switch d.Kind {
		case DefectReorder:
			if a := d.At; a+1 < n {
				// Меняется содержимое, метки остаются на местах.
				pkts[a].TS, pkts[a+1].TS = pkts[a+1].TS, pkts[a].TS
				pkts[a], pkts[a+1] = pkts[a+1], pkts[a]
			}
		case DefectLoss:
			for j := d.At; j < min(d.At+max(d.N, 1), n); j++ {
				drop[j] = true
			}
		case DefectDuplicate:
			dur := d.Dur
			if dur == 0 {
				dur = defaultDupDelay
			}
			dups[d.At] = append(dups[d.At], dur)
		case DefectTimeBack:
			back[d.At] += d.Dur.Nanoseconds()
		default:
			// Дефекты источника применены в sourceFrames.
		}
	}
	for i, p := range pkts {
		if drop[i] {
			continue
		}
		items = append(items, item{Packet: p, back: back[i]})
		for _, dur := range dups[i] {
			q := p
			q.TS += dur.Nanoseconds()
			q.Dup = true
			items = append(items, item{Packet: q})
		}
	}
	return items
}

// Mix объединяет потоки в один захват, сортируя кадры по времени (устойчиво),
// и проставляет Packet.Stream.
//
// Слияние k-путевое: порядок кадров внутри потока сохраняется, поэтому кадр
// с меткой назад (DefectTimeBack) остаётся после своих предшественников.
// При равных метках первым идёт поток с меньшим индексом.
func Mix(streams ...[]Packet) []Packet {
	total := 0
	for _, s := range streams {
		total += len(s)
	}
	out := make([]Packet, 0, total)
	pos := make([]int, len(streams))
	for len(out) < total {
		best := -1
		for s, pkts := range streams {
			if pos[s] < len(pkts) &&
				(best < 0 || pkts[pos[s]].TS < streams[best][pos[best]].TS) {
				best = s
			}
		}
		p := streams[best][pos[best]]
		p.Stream = best
		out = append(out, p)
		pos[best]++
	}
	return out
}

// DropWindow удаляет все кадры с меткой в [from, from+dur) — потеря на стороне
// захвата у всех потоков сразу [05, 11.4].
func DropWindow(pkts []Packet, from int64, dur time.Duration) []Packet {
	to := from + dur.Nanoseconds()
	return filterPackets(pkts, func(p *Packet) bool { return p.TS < from || p.TS >= to })
}

// FilterLan оставляет копии одной LAN (файл eth0 или eth1).
func FilterLan(pkts []Packet, lan uint8) []Packet {
	return filterPackets(pkts, func(p *Packet) bool { return p.Lan == lan })
}

// filterPackets возвращает новый срез из кадров, для которых keep — истина.
func filterPackets(pkts []Packet, keep func(p *Packet) bool) []Packet {
	out := make([]Packet, 0, len(pkts))
	for i := range pkts {
		if keep(&pkts[i]) {
			out = append(out, pkts[i])
		}
	}
	return out
}

// ToLRE имитирует выход LRE (prp0): одна копия каждого кадра, RCT снят.
//
// Из копий кадра (Stream, Index) остаётся первая в срезе (для среза,
// отсортированного по времени, — первая по времени). Дубль DefectDuplicate
// считается отдельным кадром и проходит LRE — это утечка дубля prp0 [05, 11.2].
// RCT снимается и при FCS: FCS пересчитывается. Lan и Seq обнуляются.
func ToLRE(pkts []Packet) []Packet {
	type key struct {
		stream, index int
		dup           bool
	}
	seen := make(map[key]bool, len(pkts))
	out := make([]Packet, 0, len(pkts))
	for _, p := range pkts {
		k := key{p.Stream, p.Index, p.Dup}
		if seen[k] {
			continue
		}
		seen[k] = true
		if p.Lan != 0 {
			p.Data = stripRCT(p.Data)
			p.Lan, p.Seq = 0, 0
		}
		out = append(out, p)
	}
	return out
}

// stripRCT возвращает копию кадра без RCT PRP-1. Сначала проверяется кадр
// с FCS (RCT перед последними 4 байтами, CRC сходится), затем без FCS.
func stripRCT(b []byte) []byte {
	n := len(b)
	if n >= rctLen+fcsLen && hasFCS(b) &&
		binary.BigEndian.Uint16(b[n-fcsLen-2:]) == PRPSuffix {
		out := slices.Clone(b[:n-fcsLen-rctLen])
		return binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
	}
	if n >= rctLen && binary.BigEndian.Uint16(b[n-2:]) == PRPSuffix {
		return slices.Clone(b[:n-rctLen])
	}
	return b
}

// hasFCS сообщает, что последние 4 байта — верный CRC32 Ethernet.
func hasFCS(b []byte) bool {
	n := len(b) - fcsLen
	return crc32.ChecksumIEEE(b[:n]) == binary.LittleEndian.Uint32(b[n:])
}

// SplitPRP раскладывает поток с RCT на файлы объекта [05, 11.1]: eth0 (LAN A),
// eth1 (LAN B) и prp0 (выход LRE).
func SplitPRP(pkts []Packet) (eth0, eth1, prp0 []Packet) {
	return FilterLan(pkts, LanA), FilterLan(pkts, LanB), ToLRE(pkts)
}
