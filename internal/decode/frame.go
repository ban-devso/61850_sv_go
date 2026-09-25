package decode

import "errors"

// EtherType, которые различает декодер [05, 1.1, 6.2].
const (
	EtherTypeVLAN = 0x8100
	EtherTypeQinQ = 0x88A8
	EtherTypeHSR  = 0x892F
	EtherTypeSV   = 0x88BA
	PRPSuffix     = 0x88FB
)

// MaxVLAN — сколько тегов 802.1Q сохраняется; остальные пропускаются.
const MaxVLAN = 4

// Ошибки Decode. Кадр SV с нарушениями формата ошибкой не считается:
// нарушения попадают в Frame.Problems.
var (
	// ErrNotSV — кадр не SV (другой EtherType).
	ErrNotSV = errors.New("кадр не SV")
	// ErrShort — кадр короче заголовка Ethernet и SV.
	ErrShort = errors.New("кадр слишком короткий")
)

// Problem — нарушение формата кадра SV. Коды совпадают с [02, 3.4].
type Problem uint8

// Нарушения формата.
const (
	// SVLengthBad — Length < 8 или больше числа байт после EtherType;
	// кадр дальше не разбирается [05, 12.2 п. 1].
	SVLengthBad Problem = iota
	// ASDUFieldSize — поле фиксированной длины другого размера; ASDU
	// помечается невалидным [05, 1.2, 12.2 п. 4].
	ASDUFieldSize
	// NoASDUMismatch — noASDU ≠ числу элементов 0x30 [05, 12.2 п. 5].
	NoASDUMismatch
	// PRPLSDUBad — LSDUsize ≠ len(кадр без FCS) − 14 − 4·nVLAN [05, 6.1].
	PRPLSDUBad
	numProblems
)

var problemCodes = [numProblems]string{
	SVLengthBad:    "SV_LENGTH_BAD",
	ASDUFieldSize:  "ASDU_FIELD_SIZE",
	NoASDUMismatch: "NOASDU_MISMATCH",
	PRPLSDUBad:     "PRP_LSDU_BAD",
}

// Code возвращает код нарушения, например "SV_LENGTH_BAD".
func (p Problem) Code() string {
	if p < numProblems {
		return problemCodes[p]
	}
	return "UNKNOWN"
}

// Problems — набор нарушений кадра (битовая маска по Problem).
type Problems uint8

// Has сообщает, есть ли нарушение p.
func (s Problems) Has(p Problem) bool { return s&(1<<p) != 0 }

// Add добавляет нарушение p.
func (s *Problems) Add(p Problem) { *s |= 1 << p }

// VLAN — тег 802.1Q (или 802.1ad).
type VLAN struct {
	TPID     uint16
	Priority uint8
	DEI      bool
	VID      uint16
}

// HSR — тег HSR [05, 6.2]; LSDU_BAD — HSR_LSDU_BAD в анализе.
type HSR struct {
	Present  bool
	Path     uint8
	LSDUSize uint16
	SeqNr    uint16
	// LSDUOK — LSDUSize равен числу байт от тега до конца кадра без FCS.
	LSDUOK bool
	// LSDUExpected — число байт от поля Path до конца кадра без FCS
	// [02, 3.1 п. 7]. FCS известен, только если RCT PRP найден после неё.
	LSDUExpected int
}

// PRP — трейлер RCT PRP-1 или PRP-0 [05, 6.1, 12.2 п. 2].
type PRP struct {
	Present bool
	// PRP0 — трейлер PRP-0 (4 байта без суффикса 0x88FB), найден эвристикой
	// Wireshark (Options.PRP0); false — PRP-1.
	PRP0     bool
	SeqNr    uint16
	LanID    uint8 // старший полубайт слова LanId | LSDUsize: 0xA или 0xB
	LSDUSize uint16
	// LSDUExpected — число байт от EtherType до конца трейлера без VLAN:
	// len(кадр без FCS) − 14 − 4·nVLAN − PadAfter.
	LSDUExpected int
	// LSDUOK — LSDUSize = LSDUExpected. У PRP-0 всегда true: совпадение
	// размера — условие, по которому трейлер найден.
	LSDUOK bool
	// AfterFCS — трейлер найден только после отбрасывания 4 байт FCS.
	AfterFCS bool
	// PadAfter — байт между трейлером PRP-0 и концом кадра без FCS
	// (паддинг, добавленный после RCT); у PRP-1 всегда 0.
	PadAfter int
}

// Options — настройки разбора кадра.
type Options struct {
	// PRP0 — искать трейлер PRP-0 эвристикой Wireshark, если PRP-1 не найден
	// [05, 6.1 п. 2–3]. По умолчанию выключено: PRP-0 (IEC 62439-3:2010)
	// в дампах проекта не встречается, а поиск без суффикса может принять
	// за трейлер случайный хвост кадра.
	PRP0 bool
}

// TagSet — битовая маска встреченных тегов ASDU: бит i ↔ тег 0x80+i
// (0x80…0x89).
type TagSet uint16

// Has сообщает, встречался ли тег (0x80…0x89).
func (t TagSet) Has(tag byte) bool {
	return tag >= 0x80 && tag <= 0x8F && t&(1<<(tag-0x80)) != 0
}

// Add отмечает тег (0x80…0x8F); остальные игнорируются.
func (t *TagSet) Add(tag byte) {
	if tag >= 0x80 && tag <= 0x8F {
		*t |= 1 << (tag - 0x80)
	}
}

// MarshalText — теги строкой, как String (JSON).
func (t TagSet) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// String возвращает теги через пробел, например "80 82 83 85 87".
// Аллоцирует; не для горячего пути.
func (t TagSet) String() string {
	const hex = "0123456789ABCDEF"
	b := make([]byte, 0, 3*16)
	for i := range 16 {
		if t&(1<<i) == 0 {
			continue
		}
		if len(b) > 0 {
			b = append(b, ' ')
		}
		tag := 0x80 + i
		b = append(b, hex[tag>>4], hex[tag&0xF])
	}
	return string(b)
}

// ASDU — разобранный ASDU. Срезы указывают в данные кадра и действительны,
// пока действительны они.
type ASDU struct {
	SvID       []byte
	DatSet     []byte // nil — поля нет
	SmpCnt     uint16
	ConfRev    uint32
	RefrTm     []byte // nil — поля нет
	SmpSynch   uint8
	SmpRate    uint16
	SmpMod     uint16
	SmpModLen  uint8 // 0 — поля нет; 1 или 2 байта (1 — предупреждение [02, 3.1 п. 6])
	GmIdentity []byte
	SeqData    []byte

	Tags    TagSet // встреченные теги
	Unknown int    // незнакомые теги внутри ASDU

	// Valid = false при ASDU_FIELD_SIZE или при выходе TLV за границы ASDU;
	// такой ASDU в статистику не попадает.
	Valid bool
	// BadTag и BadLen — первое поле с неверным размером.
	BadTag byte
	BadLen int
}

// HasSmpRate сообщает, передано ли поле smpRate.
func (a *ASDU) HasSmpRate() bool { return a.Tags.Has(0x86) }

// Frame — разобранный кадр SV. Переиспользуется между вызовами Decode:
// ёмкость ASDUs сохраняется, поэтому на горячем пути нет аллокаций.
type Frame struct {
	Dst, Src [6]byte
	VLANs    [MaxVLAN]VLAN
	NVLAN    int // число тегов 802.1Q в кадре (может быть больше MaxVLAN)
	HSR      HSR
	// EtherType — внутренний EtherType после VLAN и HSR.
	EtherType uint16

	APPID     uint16
	Length    uint16
	Reserved1 uint16
	Reserved2 uint16
	Simulate  bool // бит 15 Reserved1
	// PayloadLen — число байт после EtherType SV (включая трейлер).
	PayloadLen int

	NoASDU      int
	HasSecurity bool
	ASDUs       []ASDU
	// UnknownTags — незнакомые теги в savPdu и во всех ASDU.
	UnknownTags int

	PRP      PRP
	Problems Problems
}

// VID возвращает VLAN ID первого тега и true, если тег есть.
func (f *Frame) VID() (uint16, bool) {
	if f.NVLAN == 0 {
		return 0, false
	}
	return f.VLANs[0].VID, true
}
