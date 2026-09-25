package svtest

import (
	"encoding/binary"
	"hash/crc32"
)

// MAC — адрес Ethernet.
type MAC [6]byte

// Типовые адреса для тестов.
var (
	// DstMAC — групповой адрес SV по 9-2LE [05, 2].
	DstMAC = MAC{0x01, 0x0C, 0xCD, 0x04, 0x00, 0x00}
	// SrcMAC — адрес MU с OUI PLC Technology, как на реальных дампах [05, 11.1].
	SrcMAC = MAC{0x9C, 0xD3, 0x32, 0x00, 0x00, 0x01}
)

// EtherType, используемые кодировщиком.
const (
	EtherTypeVLAN = 0x8100
	EtherTypeHSR  = 0x892F
	EtherTypeSV   = 0x88BA
	PRPSuffix     = 0x88FB
)

// LAN PRP [05, 6.1].
const (
	LanA = 0xA
	LanB = 0xB
)

// VLAN — тег 802.1Q.
type VLAN struct {
	Priority uint8 // PCP, 0…7
	DEI      bool
	VID      uint16 // 0…4095
}

// HSR — тег HSR [05, 6.2]; ставится после VLAN-тегов.
type HSR struct {
	Path  uint8  // 4 бита
	SeqNr uint16 //
	// LSDUSize < 0 — вычислить верное значение (от тега до конца кадра без FCS).
	LSDUSize int
}

// PRP — трейлер RCT PRP-1 или PRP-0 [05, 6.1].
type PRP struct {
	SeqNr uint16
	LanID uint8 // 4 бита: LanA, LanB или любое значение для порчи
	// LSDUSize < 0 — вычислить верное значение: число байт от EtherType до
	// конца RCT без тегов VLAN (без FCS и паддинга после RCT).
	LSDUSize int
	// PRP0 — трейлер PRP-0: 4 байта SeqNr, LanId | LSDUsize без суффикса
	// 0x88FB (IEC 62439-3:2010) [05, 6.1].
	PRP0 bool
}

// TLV — произвольный элемент BER (для незнакомых тегов и порчи).
type TLV struct {
	Tag   byte
	Value []byte
}

// ASDU — один блок отсчёта. Необязательные поля задаются указателями или
// срезами: nil — поле не кодируется.
type ASDU struct {
	SvID       string
	DatSet     *string
	SmpCnt     uint16
	ConfRev    uint32
	RefrTm     []byte // 8 байт UtcTime
	SmpSynch   uint8
	SmpRate    *uint16
	SeqData    []byte // N × 8 байт; см. SeqData()
	SmpMod     *uint16
	SmpModLen  int    // 0 — 2 байта по ASN.1; 1 — как ждёт libiec61850-subscriber
	GmIdentity []byte // 8 байт EUI-64

	// FieldSize переопределяет размер значения поля фиксированной длины
	// (ключ — тег 0x82, 0x83, 0x84, 0x85, 0x86, 0x89) для порчи ASDU_FIELD_SIZE.
	// Значение дополняется нулями или обрезается до заданного размера.
	FieldSize map[byte]int
	// Extra — незнакомые теги, дописываемые в конец ASDU.
	Extra []TLV
}

// Frame — описание кадра SV для кодировщика.
type Frame struct {
	Dst, Src MAC
	VLANs    []VLAN // 0…2 и больше тегов
	HSR      *HSR

	APPID     uint16
	Simulate  bool   // бит 15 Reserved1
	Reserved1 uint16 // остальные биты Reserved1 (бит 15 задаётся Simulate)
	Reserved2 uint16

	// NoASDU < 0 — записать len(ASDUs); иначе записать это значение (порча
	// NOASDU_MISMATCH).
	NoASDU   int
	Security []byte // nil — поля нет; иначе TLV с тегом SecurityTag
	// SecurityTag — тег security: 0 означает 0xA1 [05, 12.1].
	SecurityTag byte
	ASDUs       []ASDU
	// PDUExtra — незнакомые теги, дописываемые в savPdu после seqASDU.
	PDUExtra []TLV

	// LongForm кодирует все длины savPdu, seqASDU, ASDU, svID и seqData
	// в длинной форме BER (0x81 L или 0x82 L L), даже если они < 128.
	LongForm bool
	// Length ≥ 0 — записать в поле Length это значение (порча SV_LENGTH_BAD);
	// < 0 — верное значение 8 + длина APDU.
	Length int
	// Padding — число нулевых байт после PDU (до RCT).
	Padding int
	PRP     *PRP
	// PadAfterRCT — число нулевых байт после RCT (до FCS): паддинг,
	// добавленный после снятия тега VLAN в пути [05, 6.1 п. 2]. В LSDUsize
	// не входит.
	PadAfterRCT int
	// FCS — дописать 4 байта CRC32 Ethernet.
	FCS bool
}

// NewFrame возвращает кадр 9-2LE с одним ASDU: типовые адреса, один тег VLAN
// (priority 4, VID 0), APPID 0x4000, confRev 1, smpSynch 1, 8 каналов.
func NewFrame(svID string, smpCnt uint16) Frame {
	return Frame{
		Dst:    DstMAC,
		Src:    SrcMAC,
		VLANs:  []VLAN{{Priority: 4}},
		APPID:  0x4000,
		NoASDU: -1,
		Length: -1,
		ASDUs: []ASDU{{
			SvID:     svID,
			SmpCnt:   smpCnt,
			ConfRev:  1,
			SmpSynch: 1,
			SeqData:  SeqData(8),
		}},
	}
}

// SeqData возвращает датасет из n каналов (INT32 + quality 0) с детерминированными
// значениями.
//
// Значение канала c — 1000·(c+1) с чередующимся знаком (+, −, +, …), как токи
// и напряжения 9-2LE в единицах масштаба [05, 2]; quality — 0 (good).
func SeqData(n int) []byte {
	b := make([]byte, channelSize*n)
	for c := range n {
		v := int32(c+1) * 1000
		if c%2 == 1 {
			v = -v
		}
		binary.BigEndian.PutUint32(b[channelSize*c:], uint32(v)) //nolint:gosec // дополнительный код INT32
	}
	return b
}

// SetQuality записывает quality q канала c (с 0) в датасет seq [05, 2.1]:
// 4 байта big-endian после INT32 значения.
func SetQuality(seq []byte, c int, q uint32) {
	binary.BigEndian.PutUint32(seq[channelSize*c+4:], q)
}

// Encode кодирует кадр в байты Ethernet.
func (f *Frame) Encode() []byte {
	return f.AppendEncode(nil)
}

// AppendEncode дописывает закодированный кадр к dst и возвращает результат.
//
// Раскладка кадра [05, 1.1, 6.1, 6.2]: MAC, теги 802.1Q, HSR-тег, EtherType
// 0x88BA, заголовок SV, APDU, паддинг, RCT PRP-1 или PRP-0, паддинг после
// RCT, FCS.
func (f *Frame) AppendEncode(dst []byte) []byte {
	start := len(dst)
	dst = append(dst, f.Dst[:]...)
	dst = append(dst, f.Src[:]...)
	for _, v := range f.VLANs {
		dst = binary.BigEndian.AppendUint16(dst, EtherTypeVLAN)
		dst = binary.BigEndian.AppendUint16(dst, v.tci())
	}
	hsrOff := -1
	if f.HSR != nil {
		dst = binary.BigEndian.AppendUint16(dst, EtherTypeHSR)
		hsrOff = len(dst)
		dst = append(dst, 0, 0) // Path | LSDUsize — после сборки кадра
		dst = binary.BigEndian.AppendUint16(dst, f.HSR.SeqNr)
	}
	dst = binary.BigEndian.AppendUint16(dst, EtherTypeSV)

	hdr := len(dst)
	dst = append(dst, make([]byte, svHeaderLen)...)
	dst = f.appendAPDU(dst)
	// Length = 8 + длина APDU [05, 1.1].
	length := len(dst) - hdr
	if f.Length >= 0 {
		length = f.Length
	}
	r1 := f.Reserved1 &^ simulateBit
	if f.Simulate {
		r1 |= simulateBit
	}
	binary.BigEndian.PutUint16(dst[hdr:], f.APPID)
	binary.BigEndian.PutUint16(dst[hdr+2:], uint16(length&0xFFFF))
	binary.BigEndian.PutUint16(dst[hdr+4:], r1)
	binary.BigEndian.PutUint16(dst[hdr+6:], f.Reserved2)

	dst = append(dst, make([]byte, f.Padding)...)
	if f.PRP != nil {
		dst = f.PRP.appendRCT(dst, len(dst)-start-ethHeaderLen-vlanTagLen*len(f.VLANs))
	}
	dst = append(dst, make([]byte, f.PadAfterRCT)...)
	if f.HSR != nil {
		// LSDUsize HSR — от поля Path до конца кадра без FCS [05, 6.2].
		lsdu := f.HSR.LSDUSize
		if lsdu < 0 {
			lsdu = len(dst) - hsrOff
		}
		binary.BigEndian.PutUint16(dst[hsrOff:], nibble12(f.HSR.Path, lsdu))
	}
	if f.FCS {
		// CRC32 Ethernet передаётся младшим байтом вперёд.
		dst = binary.LittleEndian.AppendUint32(dst, crc32.ChecksumIEEE(dst[start:]))
	}
	return dst
}

// appendRCT дописывает RCT; before — LSDU до RCT: байт от EtherType до
// начала RCT без тегов VLAN. LSDUsize включает паддинг перед RCT и сам RCT
// [05, 6.1].
func (p *PRP) appendRCT(dst []byte, before int) []byte {
	n := rctLen
	if p.PRP0 {
		n = rct0Len
	}
	lsdu := p.LSDUSize
	if lsdu < 0 {
		lsdu = before + n
	}
	dst = binary.BigEndian.AppendUint16(dst, p.SeqNr)
	dst = binary.BigEndian.AppendUint16(dst, nibble12(p.LanID, lsdu))
	if !p.PRP0 {
		dst = binary.BigEndian.AppendUint16(dst, PRPSuffix)
	}
	return dst
}

// Размеры частей кадра, байт.
const (
	ethHeaderLen = 14 // dst + src + EtherType
	vlanTagLen   = 4
	svHeaderLen  = 8 // APPID, Length, Reserved1, Reserved2
	rctLen       = 6
	rct0Len      = 4 // RCT PRP-0 без суффикса
	fcsLen       = 4
	channelSize  = 8 // INT32 + quality [05, 2]
)

// simulateBit — бит Simulate в Reserved1 [05, 1.1].
const simulateBit = 0x8000

// Теги BER savPdu и ASDU [05, 1.2].
const (
	tagSavPdu     = 0x60
	tagNoASDU     = 0x80
	tagSecurity   = 0xA1
	tagSeqASDU    = 0xA2
	tagASDU       = 0x30
	tagSvID       = 0x80
	tagDatSet     = 0x81
	tagSmpCnt     = 0x82
	tagConfRev    = 0x83
	tagRefrTm     = 0x84
	tagSmpSynch   = 0x85
	tagSmpRate    = 0x86
	tagSeqData    = 0x87
	tagSmpMod     = 0x88
	tagGmIdentity = 0x89
)

// tci возвращает TCI тега 802.1Q: PCP(3) | DEI(1) | VID(12).
func (v VLAN) tci() uint16 {
	t := uint16(v.Priority&0x7)<<13 | v.VID&0x0FFF
	if v.DEI {
		t |= 1 << 12
	}
	return t
}

// nibble12 упаковывает 4-битное значение и 12-битный размер в одно слово
// (LanId | LSDUsize у RCT, Path | LSDUsize у HSR).
func nibble12(hi uint8, size int) uint16 {
	return uint16(hi&0xF)<<12 | uint16(size&0x0FFF)
}

func (f *Frame) appendAPDU(dst []byte) []byte {
	n := f.NoASDU
	if n < 0 {
		n = len(f.ASDUs)
	}
	body := appendTLV(nil, tagNoASDU, appendBERUint(nil, n), false)
	if f.Security != nil {
		tag := f.SecurityTag
		if tag == 0 {
			tag = tagSecurity
		}
		body = appendTLV(body, tag, f.Security, false)
	}
	var seq, asdu []byte
	for i := range f.ASDUs {
		asdu = f.ASDUs[i].appendFields(asdu[:0], f.LongForm)
		seq = appendTLV(seq, tagASDU, asdu, f.LongForm)
	}
	body = appendTLV(body, tagSeqASDU, seq, f.LongForm)
	body = appendTLVs(body, f.PDUExtra)
	return appendTLV(dst, tagSavPdu, body, f.LongForm)
}

// appendFields дописывает поля ASDU в фиксированном порядке тегов
// 80…89 и незнакомые теги Extra [05, 1.2].
func (a *ASDU) appendFields(dst []byte, long bool) []byte {
	var buf [8]byte
	dst = appendTLV(dst, tagSvID, []byte(a.SvID), long)
	if a.DatSet != nil {
		dst = appendTLV(dst, tagDatSet, []byte(*a.DatSet), false)
	}
	dst = a.appendFixed(dst, tagSmpCnt, binary.BigEndian.AppendUint16(buf[:0], a.SmpCnt), 2)
	dst = a.appendFixed(dst, tagConfRev, binary.BigEndian.AppendUint32(buf[:0], a.ConfRev), 4)
	if a.RefrTm != nil {
		dst = a.appendFixed(dst, tagRefrTm, a.RefrTm, 8)
	}
	dst = a.appendFixed(dst, tagSmpSynch, []byte{a.SmpSynch}, 1)
	if a.SmpRate != nil {
		dst = a.appendFixed(dst, tagSmpRate, binary.BigEndian.AppendUint16(buf[:0], *a.SmpRate), 2)
	}
	dst = appendTLV(dst, tagSeqData, a.SeqData, long)
	if a.SmpMod != nil {
		v := binary.BigEndian.AppendUint16(buf[:0], *a.SmpMod)
		if a.SmpModLen == 1 {
			// libiec61850-subscriber ждёт 1 байт [05, 1.2].
			dst = a.appendFixed(dst, tagSmpMod, v[1:], 1)
		} else {
			dst = a.appendFixed(dst, tagSmpMod, v, 2)
		}
	}
	if a.GmIdentity != nil {
		dst = a.appendFixed(dst, tagGmIdentity, a.GmIdentity, 8)
	}
	return appendTLVs(dst, a.Extra)
}

// appendFixed дописывает поле фиксированного размера size (или FieldSize[tag]):
// значение обрезается справа или дополняется нулями справа.
func (a *ASDU) appendFixed(dst []byte, tag byte, val []byte, size int) []byte {
	if s, ok := a.FieldSize[tag]; ok {
		size = s
	}
	dst = append(dst, tag)
	dst = appendBERLen(dst, size, false)
	n := min(len(val), size)
	dst = append(dst, val[:n]...)
	return append(dst, make([]byte, size-n)...)
}

func appendTLVs(dst []byte, tlvs []TLV) []byte {
	for _, t := range tlvs {
		dst = appendTLV(dst, t.Tag, t.Value, false)
	}
	return dst
}

func appendTLV(dst []byte, tag byte, val []byte, long bool) []byte {
	dst = append(dst, tag)
	dst = appendBERLen(dst, len(val), long)
	return append(dst, val...)
}

// appendBERLen дописывает длину BER: короткая форма для < 128, иначе
// 0x81 L или 0x82 L L [05, 1.2]; long — всегда длинная форма.
func appendBERLen(dst []byte, n int, long bool) []byte {
	switch {
	case n < 0x80 && !long:
		return append(dst, byte(n&0xFF))
	case n <= 0xFF:
		return append(dst, 0x81, byte(n&0xFF))
	case n <= 0xFFFF:
		return append(dst, 0x82, byte(n>>8&0xFF), byte(n&0xFF))
	default:
		panic("svtest: длина BER больше 65535")
	}
}

// appendBERUint дописывает неотрицательное число как минимальный BER INTEGER:
// старший бит первого байта — знаковый, поэтому 128…255 занимают 2 байта.
func appendBERUint(dst []byte, v int) []byte {
	n := 1
	for n < 8 && v >= 1<<(8*n-1) {
		n++
	}
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, byte(v>>(8*i)&0xFF))
	}
	return dst
}
