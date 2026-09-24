package decode

import (
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// maxASDUs — верхняя граница числа ASDU: каждый занимает не меньше 2 байт.
func maxASDUs(n int) int { return n / 2 }

func FuzzDecode(f *testing.F) {
	for _, tc := range decodeCases() {
		f.Add(tc.data)
	}
	f.Add(fullFrame())
	// Первые кадры потоков кругового прохода: все LAN, HSR, FCS, паддинг.
	for _, tc := range roundTripCases() {
		for _, p := range svtest.Generate(tc.cfg)[:4] {
			f.Add(p.Data)
		}
	}
	var reused Frame
	f.Fuzz(func(t *testing.T, data []byte) {
		var fr Frame
		err := fr.Decode(data)
		if err != nil && len(fr.ASDUs) != 0 {
			t.Fatalf("ошибка %v, но ASDU %d", err, len(fr.ASDUs))
		}
		if len(fr.ASDUs) > maxASDUs(len(data)) {
			t.Fatalf("ASDU %d при длине кадра %d", len(fr.ASDUs), len(data))
		}
		for i := range fr.ASDUs {
			a := &fr.ASDUs[i]
			for _, s := range [][]byte{a.SvID, a.DatSet, a.RefrTm, a.GmIdentity, a.SeqData} {
				if !within(s, data) {
					t.Fatalf("ASDU %d: срез вне кадра", i)
				}
			}
		}
		_ = reused.Decode(fullFrame())
		errReused := reused.Decode(data)
		if (err == nil) != (errReused == nil) || !framesEqual(&fr, &reused) {
			t.Fatalf("переиспользованный кадр отличается")
		}
	})
}

// within сообщает, что s — подсрез data (пустой срез допустим).
func within(s, data []byte) bool {
	if len(s) == 0 {
		return true
	}
	for i := range data {
		if &data[i] == &s[0] {
			return i+len(s) <= len(data)
		}
	}
	return false
}

func benchDecode(b *testing.B, data []byte) {
	var f Frame
	if err := f.Decode(data); err != nil || f.Problems != 0 {
		b.Fatalf("кадр не разобран: %v %b", err, f.Problems)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		_ = f.Decode(data)
	}
}

// BenchmarkDecode — кадр 9-2LE noASDU 1, VLAN + RCT, 8 каналов.
func BenchmarkDecode(b *testing.B) {
	benchDecode(b, encode(realEth0(), nil))
}

// BenchmarkDecodeNoASDU8 — 8 ASDU по 8 каналов, VLAN + RCT.
func BenchmarkDecodeNoASDU8(b *testing.B) {
	benchDecode(b, encode(oneVLAN(manyASDU(8)...), func(f *svtest.Frame) {
		f.PRP = &svtest.PRP{LanID: svtest.LanA, LSDUSize: -1}
	}))
}
