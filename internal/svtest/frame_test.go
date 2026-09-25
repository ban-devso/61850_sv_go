package svtest_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// unhex разбирает шестнадцатеричную строку с пробелами и переводами строк.
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatalf("неверный эталон: %v", err)
	}
	return b
}

// seqData8 — SeqData(8), выписанный вручную: значения ±1000·(c+1), quality 0.
const seqData8 = `
000003E8 00000000  FFFFF830 00000000  00000BB8 00000000  FFFFF060 00000000
00001388 00000000  FFFFE890 00000000  00001B58 00000000  FFFFE0C0 00000000`

func TestSeqData(t *testing.T) {
	t.Parallel()

	if got, want := svtest.SeqData(8), unhex(t, seqData8); !bytes.Equal(got, want) {
		t.Fatalf("SeqData(8):\n got %X\nwant %X", got, want)
	}
	if got := svtest.SeqData(0); len(got) != 0 {
		t.Fatalf("SeqData(0): длина %d", len(got))
	}
	if got := svtest.SeqData(3); len(got) != 24 {
		t.Fatalf("SeqData(3): длина %d, ожидалось 24", len(got))
	}
}

// Эталонные кадры выписаны вручную по [05, 1.1, 1.2, 6.1].
func TestEncodeReference(t *testing.T) {
	t.Parallel()

	// 9-2LE: VLAN priority 4, один ASDU, теги 80 82 83 85 87, RCT LAN A.
	// ASDU = 6+4+6+3+66 = 85 (0x55); seqASDU = 87 (0x57); savPdu = 3+89 = 92
	// (0x5C); Length = 8 + 94 = 102 (0x66); кадр без FCS = 126 байт,
	// LSDUsize = 126 − 14 − 4 = 108 (0x06C).
	le := svtest.NewFrame("MU01", 1)
	le.PRP = &svtest.PRP{SeqNr: 5, LanID: svtest.LanA, LSDUSize: -1}
	leWant := `
010CCD040000 9CD332000001 8100 8000 88BA
4000 0066 0000 0000
605C 800101 A257 3055
  8004 4D553031
  8202 0001
  8304 00000001
  8501 01
  8740` + seqData8 + `
0005 A06C 88FB`

	// Все поля ASDU, длинная форма, security, Simulate, паддинг, без VLAN.
	// ASDU = 62 (0x3E); seqASDU = 3+62 = 65 (0x41); savPdu = 3+4+68+3 = 78
	// (0x4E), с заголовком 81 байт; Length = 89 (0x59).
	datSet := "D"
	smpRate := uint16(4800)
	smpMod := uint16(1)
	all := svtest.Frame{
		Dst:       svtest.DstMAC,
		Src:       svtest.SrcMAC,
		APPID:     0x4001,
		Simulate:  true,
		Reserved1: 0x0001,
		Reserved2: 0x1234,
		NoASDU:    -1,
		Security:  []byte{0xAA, 0xBB},
		ASDUs: []svtest.ASDU{{
			SvID:       "A",
			DatSet:     &datSet,
			SmpCnt:     0x0102,
			ConfRev:    0x01020304,
			RefrTm:     []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18},
			SmpSynch:   2,
			SmpRate:    &smpRate,
			SeqData:    svtest.SeqData(1),
			SmpMod:     &smpMod,
			GmIdentity: []byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28},
			Extra:      []svtest.TLV{{Tag: 0x8A, Value: []byte{0xEE}}},
		}},
		PDUExtra: []svtest.TLV{{Tag: 0x85, Value: []byte{0x01}}},
		LongForm: true,
		Length:   -1,
		Padding:  2,
	}
	allWant := `
010CCD040000 9CD332000001 88BA
4001 0059 8001 1234
60814E 800101 A102AABB A28141 30813E
  808101 41
  8101 44
  8202 0102
  8304 01020304
  8408 1112131415161718
  8501 02
  8602 12C0
  878108 000003E8 00000000
  8802 0001
  8908 2122232425262728
  8A01 EE
  850101
0000`

	tests := []struct {
		name  string
		frame svtest.Frame
		want  string
	}{
		{"9-2LE с VLAN и RCT", le, leWant},
		{"все поля ASDU, длинная форма", all, allWant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			want := unhex(t, tt.want)
			if got := tt.frame.Encode(); !bytes.Equal(got, want) {
				t.Fatalf("кадр:\n got %X\nwant %X", got, want)
			}
		})
	}
}

func TestAppendEncodeKeepsPrefix(t *testing.T) {
	t.Parallel()

	f := svtest.NewFrame("MU01", 7)
	f.PRP = &svtest.PRP{LanID: svtest.LanB, LSDUSize: -1}
	f.FCS = true
	prefix := []byte{1, 2, 3}
	got := f.AppendEncode(prefix[:3:3])
	if !bytes.Equal(got[:3], prefix) {
		t.Fatalf("префикс испорчен: %X", got[:3])
	}
	if want := f.Encode(); !bytes.Equal(got[3:], want) {
		t.Fatalf("AppendEncode ≠ Encode:\n got %X\nwant %X", got[3:], want)
	}
}

// noASDUField возвращает значение TLV noASDU (после 0x60 L 0x80 L).
func noASDUField(t *testing.T, frame []byte) []byte {
	t.Helper()
	p := svOffset(frame) + 8
	if frame[p] != 0x60 {
		t.Fatalf("нет savPdu: %X", frame[p])
	}
	_, p = berLen(frame, p+1)
	if frame[p] != 0x80 {
		t.Fatalf("нет noASDU: %X", frame[p])
	}
	l, p := berLen(frame, p+1)
	return frame[p : p+l]
}

func TestEncodeNoASDU(t *testing.T) {
	t.Parallel()

	// Минимальный BER INTEGER со знаковым битом.
	tests := []struct {
		n    int
		want []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{127, []byte{0x7F}},
		{128, []byte{0x00, 0x80}},
		{255, []byte{0x00, 0xFF}},
		{256, []byte{0x01, 0x00}},
		{32767, []byte{0x7F, 0xFF}},
		{32768, []byte{0x00, 0x80, 0x00}},
		{65535, []byte{0x00, 0xFF, 0xFF}},
	}
	for _, tt := range tests {
		f := svtest.NewFrame("MU01", 0)
		f.NoASDU = tt.n
		if got := noASDUField(t, f.Encode()); !bytes.Equal(got, tt.want) {
			t.Errorf("noASDU %d: got %X, want %X", tt.n, got, tt.want)
		}
	}

	// NoASDU < 0 — число ASDU.
	f := svtest.NewFrame("MU01", 0)
	f.ASDUs = append(f.ASDUs, f.ASDUs[0], f.ASDUs[0])
	if got := noASDUField(t, f.Encode()); !bytes.Equal(got, []byte{3}) {
		t.Errorf("noASDU по умолчанию: got %X, want 03", got)
	}
}

func TestEncodeBERLength(t *testing.T) {
	t.Parallel()

	// Длина seqData: короткая форма < 128, иначе 0x81 L / 0x82 L L.
	tests := []struct {
		name     string
		channels int
		long     bool
		want     []byte
	}{
		{"короткая", 15, false, []byte{0x87, 0x78}},
		{"короткая с LongForm", 15, true, []byte{0x87, 0x81, 0x78}},
		{"граница 128", 16, false, []byte{0x87, 0x81, 0x80}},
		{"0x81", 31, false, []byte{0x87, 0x81, 0xF8}},
		{"0x82", 32, false, []byte{0x87, 0x82, 0x01, 0x00}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := svtest.NewFrame("MU01", 0)
			f.ASDUs[0].SeqData = svtest.SeqData(tt.channels)
			f.LongForm = tt.long
			b := f.Encode()
			if !bytes.Contains(b, append(tt.want, svtest.SeqData(tt.channels)...)) {
				t.Fatalf("нет %X перед seqData в %X", tt.want, b)
			}
			p := parseFrame(t, b)
			if p.length != len(b)-svOffset(b) {
				t.Fatalf("Length %d, байт после EtherType %d",
					p.length, len(b)-svOffset(b))
			}
		})
	}
}

func TestEncodeFieldSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		mod  func(a *svtest.ASDU)
		want []byte
	}{
		{"smpCnt 3 байта", func(a *svtest.ASDU) {
			a.FieldSize = map[byte]int{0x82: 3}
		}, []byte{0x82, 0x03, 0x01, 0x02, 0x00}},
		{"confRev 1 байт", func(a *svtest.ASDU) {
			a.FieldSize = map[byte]int{0x83: 1}
		}, []byte{0x83, 0x01, 0x00}},
		{"smpSynch 0 байт", func(a *svtest.ASDU) {
			a.FieldSize = map[byte]int{0x85: 0}
		}, []byte{0x85, 0x00, 0x87}},
		{"smpMod 1 байт", func(a *svtest.ASDU) {
			m := uint16(1)
			a.SmpMod, a.SmpModLen = &m, 1
		}, []byte{0x88, 0x01, 0x01}},
		{"smpRate 3 байта", func(a *svtest.ASDU) {
			r := uint16(4000)
			a.SmpRate = &r
			a.FieldSize = map[byte]int{0x86: 3}
		}, []byte{0x86, 0x03, 0x0F, 0xA0, 0x00, 0x87}},
		{"refrTm 7 байт", func(a *svtest.ASDU) {
			a.RefrTm = []byte{1, 2, 3, 4, 5, 6, 7, 8}
			a.FieldSize = map[byte]int{0x84: 7}
		}, []byte{0x84, 0x07, 1, 2, 3, 4, 5, 6, 7, 0x85}},
		{"gmIdentity 9 байт", func(a *svtest.ASDU) {
			a.GmIdentity = []byte{1, 2, 3, 4, 5, 6, 7, 8}
			a.FieldSize = map[byte]int{0x89: 9}
		}, []byte{0x89, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := svtest.NewFrame("MU01", 0x0102)
			tt.mod(&f.ASDUs[0])
			b := f.Encode()
			if !bytes.Contains(b, tt.want) {
				t.Fatalf("нет %X в %X", tt.want, b)
			}
			p := parseFrame(t, b)
			if p.length != len(b)-svOffset(b) {
				t.Fatalf("Length %d не пересчитан", p.length)
			}
		})
	}
}

func TestEncodeCorruption(t *testing.T) {
	t.Parallel()

	f := svtest.NewFrame("MU01", 0)
	f.Length = 7
	b := f.Encode()
	if got := binary.BigEndian.Uint16(b[svOffset(b)+2:]); got != 7 {
		t.Errorf("Length: got %d, want 7", got)
	}

	f = svtest.NewFrame("MU01", 0)
	f.SecurityTag = 0x81
	f.Security = []byte{0x55}
	if b := f.Encode(); !bytes.Contains(b, []byte{0x80, 0x01, 0x01, 0x81, 0x01, 0x55, 0xA2}) {
		t.Errorf("security с тегом 0x81 не найден: %X", b)
	}

	f = svtest.NewFrame("MU01", 0)
	f.ASDUs[0].Extra = []svtest.TLV{{Tag: 0x9F, Value: []byte{1, 2}}}
	if b := f.Encode(); !bytes.HasSuffix(b, []byte{0x9F, 0x02, 0x01, 0x02}) {
		t.Errorf("незнакомый тег не в конце ASDU: %X", b)
	}
}

func TestEncodeVLANs(t *testing.T) {
	t.Parallel()

	f := svtest.NewFrame("MU01", 0)
	f.VLANs = []svtest.VLAN{
		{Priority: 6, VID: 102},
		{Priority: 7, DEI: true, VID: 0xFFF},
	}
	f.PRP = &svtest.PRP{LanID: svtest.LanA, LSDUSize: -1}
	b := f.Encode()
	want := []byte{0x81, 0x00, 0xC0, 0x66, 0x81, 0x00, 0xFF, 0xFF, 0x88, 0xBA}
	if !bytes.Equal(b[12:22], want) {
		t.Fatalf("VLAN: got %X, want %X", b[12:22], want)
	}
	p := parseFrame(t, b)
	if want := len(b) - 14 - 8; p.lsdu != want {
		t.Fatalf("LSDUsize %d, want %d", p.lsdu, want)
	}
}

func TestEncodePRP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		padding int
		fcs     bool
		lsdu    int
	}{
		{"без паддинга", 0, false, -1},
		{"паддинг до RCT", 5, false, -1},
		{"с FCS", 0, true, -1},
		{"паддинг и FCS", 3, true, -1},
		{"заданный LSDUsize", 0, false, 0x123},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := svtest.NewFrame("MU01", 0)
			f.Padding = tt.padding
			f.FCS = tt.fcs
			f.PRP = &svtest.PRP{SeqNr: 0xBEEF, LanID: svtest.LanB, LSDUSize: tt.lsdu}
			b := f.Encode()
			body := b
			if tt.fcs {
				body = b[:len(b)-4]
				want := crc32.ChecksumIEEE(body)
				if got := binary.LittleEndian.Uint32(b[len(b)-4:]); got != want {
					t.Fatalf("FCS %08X, want %08X", got, want)
				}
			}
			rct := body[len(body)-6:]
			if got := binary.BigEndian.Uint16(rct[0:]); got != 0xBEEF {
				t.Errorf("SeqNr %04X", got)
			}
			if got := rct[2] >> 4; got != svtest.LanB {
				t.Errorf("LanId %X", got)
			}
			if got := binary.BigEndian.Uint16(rct[4:]); got != svtest.PRPSuffix {
				t.Errorf("суффикс %04X", got)
			}
			wantLSDU := len(body) - 14 - 4
			if tt.lsdu >= 0 {
				wantLSDU = tt.lsdu
			}
			if got := int(binary.BigEndian.Uint16(rct[2:]) & 0x0FFF); got != wantLSDU {
				t.Errorf("LSDUsize %d, want %d", got, wantLSDU)
			}
			// Паддинг лежит между концом PDU и RCT и в Length не входит.
			p := parseFrame(t, b)
			pduEnd := svOffset(b) + p.length
			if got := len(body) - 6 - pduEnd; got != tt.padding {
				t.Errorf("паддинг %d, want %d", got, tt.padding)
			}
		})
	}
}

func TestEncodePRP0(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		before, after int // паддинг до и после RCT
		fcs           bool
	}{
		{"без паддинга", 0, 0, false},
		{"паддинг до RCT", 5, 0, false},
		{"паддинг после RCT", 0, 7, false},
		{"паддинг до и после, FCS", 3, 9, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := svtest.NewFrame("MU01", 0)
			f.Padding, f.PadAfterRCT, f.FCS = tt.before, tt.after, tt.fcs
			f.PRP = &svtest.PRP{SeqNr: 0xBEEF, LanID: svtest.LanA, LSDUSize: -1, PRP0: true}
			b := f.Encode()
			body := b
			if tt.fcs {
				body = b[:len(b)-4]
				if got, want := binary.LittleEndian.Uint32(b[len(b)-4:]), crc32.ChecksumIEEE(body); got != want {
					t.Fatalf("FCS %08X, want %08X", got, want)
				}
			}
			if !bytes.Equal(body[len(body)-tt.after:], make([]byte, tt.after)) {
				t.Fatalf("паддинг после RCT не нулевой")
			}
			rctEnd := len(body) - tt.after
			rct := body[rctEnd-4 : rctEnd]
			if got := binary.BigEndian.Uint16(rct); got != 0xBEEF {
				t.Errorf("SeqNr %04X", got)
			}
			if got := rct[2] >> 4; got != svtest.LanA {
				t.Errorf("LanId %X", got)
			}
			// LSDUsize — до конца RCT: паддинг после RCT не входит [05, 6.1].
			if got, want := int(binary.BigEndian.Uint16(rct[2:])&0x0FFF), rctEnd-14-4; got != want {
				t.Errorf("LSDUsize %d, want %d", got, want)
			}
			p := parseFrame(t, b)
			if got := rctEnd - 4 - (svOffset(b) + p.length); got != tt.before {
				t.Errorf("паддинг до RCT %d, want %d", got, tt.before)
			}
		})
	}
}

func TestEncodeHSR(t *testing.T) {
	t.Parallel()

	f := svtest.NewFrame("MU01", 0)
	f.HSR = &svtest.HSR{Path: 0x1, SeqNr: 0x0102, LSDUSize: -1}
	f.FCS = true
	b := f.Encode()
	// HSR после VLAN: 892F, Path|LSDU, SeqNr, 88BA.
	if got := binary.BigEndian.Uint16(b[16:]); got != svtest.EtherTypeHSR {
		t.Fatalf("EtherType HSR %04X", got)
	}
	w0 := binary.BigEndian.Uint16(b[18:])
	if got := w0 >> 12; got != 1 {
		t.Errorf("Path %d", got)
	}
	// От поля Path до конца кадра без FCS.
	if got, want := int(w0&0x0FFF), len(b)-4-18; got != want {
		t.Errorf("LSDUsize %d, want %d", got, want)
	}
	if got := binary.BigEndian.Uint16(b[20:]); got != 0x0102 {
		t.Errorf("SeqNr %04X", got)
	}
	if got := binary.BigEndian.Uint16(b[22:]); got != svtest.EtherTypeSV {
		t.Errorf("вложенный EtherType %04X", got)
	}

	f.HSR.LSDUSize = 0x0ABC
	if b := f.Encode(); binary.BigEndian.Uint16(b[18:])&0x0FFF != 0x0ABC {
		t.Errorf("заданный LSDUsize не записан")
	}
}
