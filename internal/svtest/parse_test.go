package svtest_test

import (
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Мини-разборщик для проверки генератора, пока нет пакета decode.
// Кадры считаются корректными: при выходе за границы тест падает с паникой.

// berLen читает длину BER с позиции i и возвращает её и позицию значения.
func berLen(b []byte, i int) (n, next int) {
	l := int(b[i])
	if l < 0x80 {
		return l, i + 1
	}
	k := l & 0x7F
	for j := range k {
		n = n<<8 | int(b[i+1+j])
	}
	return n, i + 1 + k
}

// svOffset возвращает смещение APPID (после EtherType 0x88BA).
func svOffset(b []byte) int {
	o := 12
	for binary.BigEndian.Uint16(b[o:]) == svtest.EtherTypeVLAN {
		o += 4
	}
	if binary.BigEndian.Uint16(b[o:]) == svtest.EtherTypeHSR {
		o += 6
	}
	return o + 2
}

type parsedASDU struct {
	svID     string
	smpCnt   uint16
	confRev  uint32
	smpSynch uint8
}

type parsed struct {
	nVLAN  int
	length int
	simBit bool
	asdus  []parsedASDU
	fcs    bool // хвост — верный CRC32
	rct    bool
	lan    uint8
	seq    uint16
	lsdu   int
}

// parseFrame разбирает кадр SV, сгенерированный svtest.
func parseFrame(t *testing.T, b []byte) parsed {
	t.Helper()
	var p parsed
	o := svOffset(b)
	for i := 12; binary.BigEndian.Uint16(b[i:]) == svtest.EtherTypeVLAN; i += 4 {
		p.nVLAN++
	}
	if binary.BigEndian.Uint16(b[o-2:]) != svtest.EtherTypeSV {
		t.Fatalf("нет EtherType SV")
	}
	p.length = int(binary.BigEndian.Uint16(b[o+2:]))
	p.simBit = b[o+4]&0x80 != 0
	pduEnd := o + p.length
	if b[o+8] != 0x60 {
		t.Fatalf("нет savPdu")
	}
	l, i := berLen(b, o+9)
	if i+l != pduEnd {
		t.Fatalf("savPdu кончается на %d, Length даёт %d", i+l, pduEnd)
	}
	for i < pduEnd {
		tag := b[i]
		l, v := berLen(b, i+1)
		if tag == 0xA2 {
			p.asdus = parseSeqASDU(b[v : v+l])
		}
		i = v + l
	}

	body := b
	if len(b) >= 4 && crc32.ChecksumIEEE(b[:len(b)-4]) ==
		binary.LittleEndian.Uint32(b[len(b)-4:]) {
		p.fcs = true
		body = b[:len(b)-4]
	}
	if len(body)-pduEnd >= 6 &&
		binary.BigEndian.Uint16(body[len(body)-2:]) == svtest.PRPSuffix {
		rct := body[len(body)-6:]
		p.rct = true
		p.seq = binary.BigEndian.Uint16(rct)
		p.lan = rct[2] >> 4
		p.lsdu = int(binary.BigEndian.Uint16(rct[2:]) & 0x0FFF)
	}
	return p
}

func parseSeqASDU(b []byte) []parsedASDU {
	var out []parsedASDU
	for i := 0; i < len(b); {
		l, v := berLen(b, i+1)
		var a parsedASDU
		for j := v; j < v+l; {
			tag := b[j]
			fl, fv := berLen(b, j+1)
			val := b[fv : fv+fl]
			// Поля испорченного размера не разбираются.
			switch {
			case tag == 0x80:
				a.svID = string(val)
			case tag == 0x82 && fl == 2:
				a.smpCnt = binary.BigEndian.Uint16(val)
			case tag == 0x83 && fl == 4:
				a.confRev = binary.BigEndian.Uint32(val)
			case tag == 0x85 && fl == 1:
				a.smpSynch = val[0]
			}
			j = fv + fl
		}
		out = append(out, a)
		i = v + l
	}
	return out
}
