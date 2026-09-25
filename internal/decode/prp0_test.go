package decode

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Трейлер PRP-0 ищется эвристикой Wireshark только с Options.PRP0
// [05, 6.1 п. 2–3].

var optPRP0 = Options{PRP0: true}

// realEth0v0 — кадр как realEth0, но с RCT PRP-0 (4 байта без суффикса).
func realEth0v0() svtest.Frame {
	f := realEth0()
	f.PRP.PRP0 = true
	return f
}

// wantPRP0 проверяет найденный трейлер PRP-0 и отсутствие нарушений.
func wantPRP0(t *testing.T, f *Frame, lan uint8, seq uint16, pad int, afterFCS bool) {
	t.Helper()
	ok(t, f)
	p := f.PRP
	if !p.Present || !p.PRP0 || p.LanID != lan || p.SeqNr != seq || !p.LSDUOK ||
		p.PadAfter != pad || p.AfterFCS != afterFCS || int(p.LSDUSize) != p.LSDUExpected {
		t.Errorf("PRP %+v", p)
	}
}

// noPRP проверяет, что трейлер не найден и нарушений нет.
func noPRP(t *testing.T, f *Frame) {
	t.Helper()
	ok(t, f)
	if f.PRP.Present {
		t.Errorf("PRP %+v", f.PRP)
	}
}

// fcsLikePRP0 — кадр без RCT с FCS, CRC которого читается как трейлер PRP-0
// LAN A или B с верным LSDUsize (подбирается smpCnt; вероятность 2/65536).
func fcsLikePRP0() []byte {
	for cnt := range 1 << 16 {
		b := encode(oneVLAN(asduLE("F", uint16(cnt), 8)), func(f *svtest.Frame) { f.FCS = true })
		w := binary.BigEndian.Uint16(b[len(b)-2:])
		lan := w >> 12
		if (lan == 0xA || lan == 0xB) && int(w&0x0FFF) == len(b)-14-4 {
			return b
		}
	}
	panic("не найден smpCnt с FCS, похожим на PRP-0")
}

func prp0Cases() []decodeCase {
	return []decodeCase{
		{
			name: "PRP-0 в конце кадра",
			data: encode(realEth0v0(), nil),
			check: func(t *testing.T, f *Frame, data []byte) {
				wantPRP0(t, f, 0xA, 777, 0, false)
				if f.PRP.LSDUExpected != len(data)-14-4 {
					t.Errorf("LSDUExpected %d", f.PRP.LSDUExpected)
				}
			},
		},
		{
			name: "PRP-0, паддинг до RCT",
			data: encode(realEth0v0(), func(f *svtest.Frame) {
				f.Padding = 12
				f.PRP.LanID = svtest.LanB
			}),
			check: func(t *testing.T, f *Frame, data []byte) { wantPRP0(t, f, 0xB, 777, 0, false) },
		},
		{
			name: "PRP-0, паддинг после RCT",
			data: encode(realEth0v0(), func(f *svtest.Frame) { f.PadAfterRCT = 7 }),
			check: func(t *testing.T, f *Frame, data []byte) {
				wantPRP0(t, f, 0xA, 777, 7, false)
				if f.PRP.LSDUExpected != len(data)-7-14-4 {
					t.Errorf("LSDUExpected %d", f.PRP.LSDUExpected)
				}
			},
		},
		{
			name:  "PRP-0 и FCS",
			data:  encode(realEth0v0(), func(f *svtest.Frame) { f.FCS = true }),
			check: func(t *testing.T, f *Frame, data []byte) { wantPRP0(t, f, 0xA, 777, 0, true) },
		},
		{
			name: "PRP-0, паддинг до и после RCT, FCS",
			data: encode(realEth0v0(), func(f *svtest.Frame) {
				f.Padding, f.PadAfterRCT, f.FCS = 3, 9, true
				f.PRP.SeqNr = 0xFFFF
			}),
			check: func(t *testing.T, f *Frame, data []byte) { wantPRP0(t, f, 0xA, 0xFFFF, 9, true) },
		},
		{
			name: "PRP-0 без VLAN",
			data: encode(realEth0v0(), func(f *svtest.Frame) { f.VLANs = nil }),
			check: func(t *testing.T, f *Frame, data []byte) {
				wantPRP0(t, f, 0xA, 777, 0, false)
				if f.PRP.LSDUExpected != len(data)-14 {
					t.Errorf("LSDUExpected %d", f.PRP.LSDUExpected)
				}
			},
		},
		{
			name: "PRP-0, два тега VLAN",
			data: encode(realEth0v0(), func(f *svtest.Frame) {
				f.VLANs = append(f.VLANs, svtest.VLAN{VID: 5})
				f.FCS = true
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				wantPRP0(t, f, 0xA, 777, 0, true)
				if f.PRP.LSDUExpected != len(data)-4-14-8 {
					t.Errorf("LSDUExpected %d", f.PRP.LSDUExpected)
				}
			},
		},
		{
			name:  "PRP-0, LanId не A/B — не трейлер",
			data:  encode(realEth0v0(), func(f *svtest.Frame) { f.PRP.LanID = 0xC }),
			check: func(t *testing.T, f *Frame, data []byte) { noPRP(t, f) },
		},
		{
			name:  "PRP-0, неверный LSDUsize — не трейлер",
			data:  encode(realEth0v0(), func(f *svtest.Frame) { f.PRP.LSDUSize = 50 }),
			check: func(t *testing.T, f *Frame, data []byte) { noPRP(t, f) },
		},
		{
			name: "случайный хвост — не трейлер",
			data: func() []byte {
				b := encode(oneVLAN(asduLE("R", 1, 8)), nil)
				return append(b, 0x5E, 0xA1, 0x07, 0xB3, 0xC4, 0x19, 0xA2, 0xFF,
					0x00, 0xB0, 0x10, 0x6D, 0xE8, 0x2B, 0xAF, 0x3C)
			}(),
			check: func(t *testing.T, f *Frame, data []byte) { noPRP(t, f) },
		},
		{
			name: "PRP-0 внутри PDU — не трейлер",
			data: func() []byte {
				// seqData оканчивается словами SeqNr, LanId A | LSDUsize кадра:
				// трейлер лёг бы в PDU.
				a := asduLE("S", 1, 0)
				a.SeqData = make([]byte, 8)
				b := encode(oneVLAN(a), nil)
				binary.BigEndian.PutUint16(b[len(b)-2:], uint16(0xA000|(len(b)-18)))
				return b
			}(),
			check: func(t *testing.T, f *Frame, data []byte) { noPRP(t, f) },
		},
		{
			name: "верный FCS, похожий на PRP-0, — не трейлер",
			data: fcsLikePRP0(),
			check: func(t *testing.T, f *Frame, data []byte) {
				noPRP(t, f)
				if n := len(data) - 4; crc32.ChecksumIEEE(data[:n]) != binary.LittleEndian.Uint32(data[n:]) {
					t.Errorf("FCS неверный")
				}
			},
		},
		{
			name: "PRP-1 с опцией PRP-0",
			data: encode(realEth0(), func(f *svtest.Frame) { f.FCS = true }),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if p := f.PRP; !p.Present || p.PRP0 || !p.AfterFCS || !p.LSDUOK {
					t.Errorf("PRP %+v", p)
				}
			},
		},
		{
			name: "HSR и PRP-0 с FCS",
			data: encode(realEth0v0(), func(f *svtest.Frame) {
				f.HSR = &svtest.HSR{Path: 1, LSDUSize: -1}
				f.FCS = true
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				wantPRP0(t, f, 0xA, 777, 0, true)
				if !f.HSR.LSDUOK {
					t.Errorf("HSR %+v", f.HSR)
				}
			},
		},
	}
}

func TestDecodePRP0(t *testing.T) {
	var f Frame
	for _, tc := range prp0Cases() {
		t.Run(tc.name, func(t *testing.T) {
			err := f.DecodeWith(tc.data, optPRP0)
			if !errors.Is(err, tc.err) {
				t.Fatalf("ошибка %v, ожидалась %v", err, tc.err)
			}
			tc.check(t, &f, tc.data)
		})
	}
}

// TestDecodePRP0Off: без Options.PRP0 трейлер PRP-0 не ищется — байты после
// PDU считаются паддингом.
func TestDecodePRP0Off(t *testing.T) {
	for _, data := range [][]byte{
		encode(realEth0v0(), nil),
		encode(realEth0v0(), func(f *svtest.Frame) { f.PadAfterRCT, f.FCS = 5, true }),
	} {
		var f Frame
		if err := f.Decode(data); err != nil {
			t.Fatal(err)
		}
		noPRP(t, &f)
	}
}

// TestDecodePRP0SameWithoutTrailer: на кадрах decodeCases без PRP-0 опция
// не меняет разбор.
func TestDecodePRP0SameWithoutTrailer(t *testing.T) {
	var f, f0 Frame
	for _, tc := range decodeCases() {
		err := f.Decode(tc.data)
		err0 := f0.DecodeWith(tc.data, optPRP0)
		if f0.PRP.PRP0 {
			t.Errorf("%s: ложный PRP-0 %+v", tc.name, f0.PRP)
			continue
		}
		if !errors.Is(err0, err) || !framesEqual(&f, &f0) {
			t.Errorf("%s: разбор с PRP-0 отличается:\n%+v\n%+v", tc.name, f, f0)
		}
	}
}

// TestDecodePRP0Reset: поля PRP-0 не протекают в следующий кадр.
func TestDecodePRP0Reset(t *testing.T) {
	var f Frame
	for _, tc := range prp0Cases() {
		_ = f.DecodeWith(encode(realEth0v0(), func(f *svtest.Frame) { f.PadAfterRCT = 3 }), optPRP0)
		var fresh Frame
		errReused := f.DecodeWith(tc.data, optPRP0)
		errFresh := fresh.DecodeWith(tc.data, optPRP0)
		if !errors.Is(errReused, errFresh) || !framesEqual(&f, &fresh) {
			t.Errorf("%s: переиспользованный кадр отличается", tc.name)
		}
	}
}

// BenchmarkDecodePRP0 — кадр realEth0 с RCT PRP-0 и паддингом после него.
func BenchmarkDecodePRP0(b *testing.B) {
	benchDecodeWith(b, encode(realEth0v0(), func(f *svtest.Frame) { f.PadAfterRCT = 4 }), optPRP0)
}

// BenchmarkDecodeNoPRPOptPRP0 — кадр без трейлера (prp0 реальных дампов)
// с включённым поиском PRP-0.
func BenchmarkDecodeNoPRPOptPRP0(b *testing.B) {
	benchDecodeWith(b, encode(oneVLAN(asduLE("AMU1", 1234, 8)), nil), optPRP0)
}

// BenchmarkDecodeFCSOptPRP0 — кадр без RCT с FCS и поиском PRP-0: худший
// случай (CRC32 и два прохода).
func BenchmarkDecodeFCSOptPRP0(b *testing.B) {
	benchDecodeWith(b, encode(oneVLAN(asduLE("AMU1", 1234, 8)), func(f *svtest.Frame) { f.FCS = true }), optPRP0)
}
