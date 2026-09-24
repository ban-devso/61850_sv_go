package decode

import "encoding/binary"

// Минимальный построитель кадров SV для тестов декодера. Намеренно
// независим от internal/svtest: кодирует BER вручную, чтобы тест
// проверял декодер, а не общий код.

var (
	testDst = [6]byte{0x01, 0x0C, 0xCD, 0x04, 0x00, 0x00}
	testSrc = [6]byte{0x9C, 0xD3, 0x32, 0x00, 0x00, 0x01}
)

// berLen кодирует длину BER; long > 0 — принудительно длинная форма
// из long байт.
func berLen(n, long int) []byte {
	if long == 0 {
		switch {
		case n < 0x80:
			return []byte{byte(n)}
		case n <= 0xFF:
			long = 1
		case n <= 0xFFFF:
			long = 2
		default:
			long = 3
		}
	}
	b := []byte{0x80 | byte(long)}
	for i := long - 1; i >= 0; i-- {
		b = append(b, byte(n>>(8*i)))
	}
	return b
}

// tlv кодирует элемент с минимальной формой длины.
func tlv(tag byte, parts ...[]byte) []byte {
	return tlvLong(tag, 0, parts...)
}

// tlvLong кодирует элемент с длинной формой длины из long байт.
func tlvLong(tag byte, long int, parts ...[]byte) []byte {
	var v []byte
	for _, p := range parts {
		v = append(v, p...)
	}
	b := append([]byte{tag}, berLen(len(v), long)...)
	return append(b, v...)
}

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// seqData возвращает n каналов по 8 байт (значение + quality).
func seqData(n int) []byte {
	b := make([]byte, 0, 8*n)
	for i := range n {
		b = binary.BigEndian.AppendUint32(b, uint32(i*100))
		b = binary.BigEndian.AppendUint32(b, 0)
	}
	return b
}

// asdu9_2LE — ASDU как на реальных дампах: теги 80 82 83 85 87.
func asdu9_2LE(svID string, smpCnt uint16, nch int) []byte {
	return tlv(0x30,
		tlv(0x80, []byte(svID)),
		tlv(0x82, u16(smpCnt)),
		tlv(0x83, u32(1)),
		tlv(0x85, []byte{1}),
		tlv(0x87, seqData(nch)),
	)
}

// savPdu собирает savPdu с noASDU и готовыми ASDU.
func savPdu(noASDU int, asdus ...[]byte) []byte {
	return tlv(0x60, tlv(0x80, intBytes(noASDU)), tlv(0xA2, asdus...))
}

// intBytes — минимальный BER INTEGER без знака (с ведущим нулём
// при установленном старшем бите).
func intBytes(v int) []byte {
	var b []byte
	for x := v; x > 0; x >>= 8 {
		b = append([]byte{byte(x)}, b...)
	}
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// rctSpec — трейлер PRP-1.
type rctSpec struct {
	seq  uint16
	lan  byte
	lsdu int // < 0 — верное значение
}

// hsrSpec — тег HSR.
type hsrSpec struct {
	path byte
	seq  uint16
	lsdu int // < 0 — верное значение
}

// frameSpec описывает кадр SV.
type frameSpec struct {
	tpids  []uint16 // TPID тегов; TCI берутся из tcis
	tcis   []uint16
	hsr    *hsrSpec
	appid  uint16
	res1   uint16
	res2   uint16
	length int // 0 — 8 + len(apdu)
	apdu   []byte
	pad    int
	rct    *rctSpec
	fcs    bool
}

// build кодирует кадр.
func (s frameSpec) build() []byte {
	b := append([]byte{}, testDst[:]...)
	b = append(b, testSrc[:]...)
	for i, tp := range s.tpids {
		b = binary.BigEndian.AppendUint16(b, tp)
		b = binary.BigEndian.AppendUint16(b, s.tcis[i])
	}
	hsrOff := -1
	if s.hsr != nil {
		b = binary.BigEndian.AppendUint16(b, EtherTypeHSR)
		hsrOff = len(b)
		b = append(b, 0, 0, 0, 0)
	}
	b = binary.BigEndian.AppendUint16(b, EtherTypeSV)
	length := s.length
	if length == 0 {
		length = 8 + len(s.apdu)
	}
	b = binary.BigEndian.AppendUint16(b, s.appid)
	b = binary.BigEndian.AppendUint16(b, uint16(length))
	b = binary.BigEndian.AppendUint16(b, s.res1)
	b = binary.BigEndian.AppendUint16(b, s.res2)
	b = append(b, s.apdu...)
	b = append(b, make([]byte, s.pad)...)
	if s.rct != nil {
		lsdu := s.rct.lsdu
		if lsdu < 0 {
			lsdu = len(b) + 6 - 14 - 4*len(s.tpids)
		}
		b = binary.BigEndian.AppendUint16(b, s.rct.seq)
		b = binary.BigEndian.AppendUint16(b, uint16(s.rct.lan)<<12|uint16(lsdu&0xFFF))
		b = binary.BigEndian.AppendUint16(b, PRPSuffix)
	}
	if s.hsr != nil {
		lsdu := s.hsr.lsdu
		if lsdu < 0 {
			lsdu = len(b) - hsrOff
		}
		binary.BigEndian.PutUint16(b[hsrOff:], uint16(s.hsr.path)<<12|uint16(lsdu&0xFFF))
		binary.BigEndian.PutUint16(b[hsrOff+2:], s.hsr.seq)
	}
	if s.fcs {
		b = append(b, 0xDE, 0xAD, 0xBE, 0xEF)
	}
	return b
}

// oneVLAN — тег как на реальных дампах: priority 6, VID 2.
func oneVLAN(s frameSpec) frameSpec {
	s.tpids = []uint16{EtherTypeVLAN}
	s.tcis = []uint16{6<<13 | 2}
	return s
}
