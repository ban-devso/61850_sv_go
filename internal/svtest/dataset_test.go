package svtest_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// seqDataOf возвращает seqData первого ASDU кадра (тег 0x87, короткая форма).
func seqDataOf(t *testing.T, b []byte, n int) []byte {
	t.Helper()
	i := bytes.Index(b, []byte{0x87, byte(8 * n)})
	if i < 0 {
		t.Fatalf("нет seqData на %d каналов", n)
	}
	return b[i+2 : i+2+8*n]
}

func TestSetQuality(t *testing.T) {
	t.Parallel()
	seq := svtest.SeqData(3)
	svtest.SetQuality(seq, 1, 0x0000_0802)
	if got := binary.BigEndian.Uint32(seq[12:]); got != 0x0802 {
		t.Fatalf("quality канала 1 %#x", got)
	}
	if v := int32(binary.BigEndian.Uint32(seq[8:])); v != -2000 { //nolint:gosec // INT32
		t.Fatalf("значение канала 1 %d", v)
	}
}

func TestGenerateDataset(t *testing.T) {
	t.Parallel()
	cfg := baseCfg(6)
	pkts := svtest.Generate(cfg,
		svtest.Defect{Kind: svtest.DefectQuality, At: 2, N: 3, Value: 0x0800},
		svtest.Defect{Kind: svtest.DefectChannels, At: 4, Value: 4},
		svtest.Defect{Kind: svtest.DefectQuality, At: 5, N: -1, Value: 0x2002},
	)
	q := func(k, n, c int) uint32 {
		return binary.BigEndian.Uint32(seqDataOf(t, pkts[k].Data, n)[8*c+4:])
	}
	if q(1, 8, 3) != 0 || q(2, 8, 3) != 0x0800 || q(3, 8, 3) != 0x0800 || q(3, 8, 2) != 0 {
		t.Fatal("quality канала 3 не с кадра 2")
	}
	if q(4, 4, 3) != 0x0800 || q(4, 4, 0) != 0 {
		t.Fatal("датасет 4 каналов с кадра 4")
	}
	for c := range 4 {
		if q(5, 4, c) != 0x2002 {
			t.Fatalf("quality всех каналов, канал %d %#x", c, q(5, 4, c))
		}
	}
}
