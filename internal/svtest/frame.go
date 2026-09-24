package svtest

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

// PRP — трейлер RCT PRP-1 [05, 6.1].
type PRP struct {
	SeqNr uint16
	LanID uint8 // 4 бита: LanA, LanB или любое значение для порчи
	// LSDUSize < 0 — вычислить верное значение: len(кадр без FCS) − 14 − 4·nVLAN.
	LSDUSize int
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
func SeqData(n int) []byte {
	panic("svtest: SeqData не реализован")
}

// Encode кодирует кадр в байты Ethernet.
func (f *Frame) Encode() []byte {
	return f.AppendEncode(nil)
}

// AppendEncode дописывает закодированный кадр к dst и возвращает результат.
func (f *Frame) AppendEncode(dst []byte) []byte {
	panic("svtest: AppendEncode не реализован")
}
