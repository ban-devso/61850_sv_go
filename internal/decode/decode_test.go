package decode

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"
)

// realEth0 — кадр как в eth0 реальных дампов: VLAN, 9-2LE, 8 каналов, RCT LAN A.
func realEth0() frameSpec {
	return oneVLAN(frameSpec{
		appid: 0x4000,
		apdu:  savPdu(1, asdu9_2LE("AMU1", 1234, 8)),
		rct:   &rctSpec{seq: 777, lan: 0xA, lsdu: -1},
	})
}

// fullASDU — ASDU со всеми опциональными полями.
func fullASDU(smpModLen int) []byte {
	smpMod := u16(1)
	if smpModLen == 1 {
		smpMod = []byte{1}
	}
	return tlv(0x30,
		tlv(0x80, []byte("FULL")),
		tlv(0x81, []byte("LD0/LLN0$MSVCB01")),
		tlv(0x82, u16(3999)),
		tlv(0x83, u32(0x01020304)),
		tlv(0x84, []byte{1, 2, 3, 4, 5, 6, 7, 8}),
		tlv(0x85, []byte{2}),
		tlv(0x86, u16(4000)),
		tlv(0x87, seqData(8)),
		tlv(0x88, smpMod),
		tlv(0x89, []byte{0xA, 0xB, 0xC, 0xFF, 0xFE, 1, 2, 3}),
	)
}

// withField заменяет значение поля tag в ASDU 9-2LE на val.
func asduWith(tag byte, val []byte) []byte {
	fields := map[byte][]byte{
		0x80: []byte("X"), 0x82: u16(1), 0x83: u32(1),
		0x85: {1}, 0x87: seqData(2),
	}
	order := []byte{0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89}
	fields[tag] = val
	var parts [][]byte
	for _, t := range order {
		if v, ok := fields[t]; ok {
			parts = append(parts, tlv(t, v))
		}
	}
	return tlv(0x30, parts...)
}

func manyASDU(n int) [][]byte {
	a := make([][]byte, n)
	for i := range a {
		a[i] = asdu9_2LE("AME1", uint16(i), 8)
	}
	return a
}

type decodeCase struct {
	name  string
	data  []byte
	err   error
	check func(t *testing.T, f *Frame, data []byte)
}

func decodeCases() []decodeCase {
	return slices.Concat(l2Cases(), trailerCases(), berCases(), asduCases(), corruptCases())
}

func TestDecode(t *testing.T) {
	var f Frame
	for _, tc := range decodeCases() {
		t.Run(tc.name, func(t *testing.T) {
			err := f.Decode(tc.data)
			if !errors.Is(err, tc.err) {
				t.Fatalf("ошибка %v, ожидалась %v", err, tc.err)
			}
			if tc.check != nil {
				tc.check(t, &f, tc.data)
			}
		})
	}
}

// ok — кадр без проблем формата, все ASDU валидны.
func ok(t *testing.T, f *Frame) {
	t.Helper()
	if f.Problems != 0 {
		t.Errorf("проблемы %b, ожидалось 0", f.Problems)
	}
	for i := range f.ASDUs {
		if !f.ASDUs[i].Valid {
			t.Errorf("ASDU %d невалиден: тег %X, длина %d",
				i, f.ASDUs[i].BadTag, f.ASDUs[i].BadLen)
		}
	}
}

func onlyProblem(t *testing.T, f *Frame, p Problem) {
	t.Helper()
	if f.Problems != Problems(1<<p) {
		t.Errorf("проблемы %b, ожидалось только %s", f.Problems, p.Code())
	}
}

func l2Cases() []decodeCase {
	return []decodeCase{
		{
			name: "9-2LE VLAN и RCT (eth0)",
			data: realEth0().build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.Dst != testDst || f.Src != testSrc {
					t.Errorf("MAC %x %x", f.Dst, f.Src)
				}
				if vid, has := f.VID(); !has || vid != 2 || f.NVLAN != 1 {
					t.Errorf("VID %d %v NVLAN %d", vid, has, f.NVLAN)
				}
				v := f.VLANs[0]
				if v.TPID != EtherTypeVLAN || v.Priority != 6 || v.DEI {
					t.Errorf("VLAN %+v", v)
				}
				if f.EtherType != EtherTypeSV || f.APPID != 0x4000 {
					t.Errorf("EtherType %X APPID %X", f.EtherType, f.APPID)
				}
				if f.PayloadLen != len(data)-18 || int(f.Length) != f.PayloadLen-6 {
					t.Errorf("PayloadLen %d Length %d", f.PayloadLen, f.Length)
				}
				p := f.PRP
				if !p.Present || p.SeqNr != 777 || p.LanID != 0xA || !p.LSDUOK || p.AfterFCS {
					t.Errorf("PRP %+v", p)
				}
				if p.LSDUExpected != len(data)-18 || int(p.LSDUSize) != p.LSDUExpected {
					t.Errorf("LSDU %d ожидалось %d", p.LSDUSize, p.LSDUExpected)
				}
				if f.NoASDU != 1 || len(f.ASDUs) != 1 || f.HasSecurity || f.UnknownTags != 0 {
					t.Errorf("noASDU %d ASDU %d", f.NoASDU, len(f.ASDUs))
				}
				a := f.ASDUs[0]
				if string(a.SvID) != "AMU1" || a.SmpCnt != 1234 || a.ConfRev != 1 ||
					a.SmpSynch != 1 || len(a.SeqData) != 64 {
					t.Errorf("ASDU %+v", a)
				}
				if a.Tags.String() != "80 82 83 85 87" || a.DatSet != nil || a.RefrTm != nil ||
					a.GmIdentity != nil || a.SmpModLen != 0 || a.HasSmpRate() {
					t.Errorf("теги %s", a.Tags)
				}
			},
		},
		{
			name: "без RCT (prp0)",
			data: oneVLAN(frameSpec{apdu: savPdu(1, asdu9_2LE("AMU1", 1, 3))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.PRP.Present || int(f.Length) != f.PayloadLen || len(f.ASDUs) != 1 {
					t.Errorf("PRP %+v Length %d", f.PRP, f.Length)
				}
			},
		},
		{
			name: "без VLAN",
			data: frameSpec{apdu: savPdu(1, asdu9_2LE("A", 1, 4))}.build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if _, has := f.VID(); has || f.NVLAN != 0 {
					t.Errorf("NVLAN %d", f.NVLAN)
				}
			},
		},
		{
			name: "QinQ 0x88A8 + 0x8100",
			data: frameSpec{
				tpids: []uint16{EtherTypeQinQ, EtherTypeVLAN},
				tcis:  []uint16{3<<13 | 1<<12 | 100, 5<<13 | 4095},
				apdu:  savPdu(1, asdu9_2LE("Q", 1, 8)),
				rct:   &rctSpec{lan: 0xB, lsdu: -1},
			}.build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				want := [2]VLAN{
					{TPID: EtherTypeQinQ, Priority: 3, DEI: true, VID: 100},
					{TPID: EtherTypeVLAN, Priority: 5, VID: 4095},
				}
				if f.NVLAN != 2 || f.VLANs[0] != want[0] || f.VLANs[1] != want[1] {
					t.Errorf("VLAN %+v", f.VLANs)
				}
				if !f.PRP.LSDUOK || f.PRP.LSDUExpected != len(data)-14-8 {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "6 тегов VLAN — сохраняются первые MaxVLAN",
			data: frameSpec{
				tpids: []uint16{EtherTypeVLAN, EtherTypeVLAN, EtherTypeVLAN, EtherTypeVLAN, EtherTypeVLAN, EtherTypeVLAN},
				tcis:  []uint16{1, 2, 3, 4, 5, 6},
				apdu:  savPdu(1, asdu9_2LE("Q", 1, 1)),
				rct:   &rctSpec{lan: 0xA, lsdu: -1},
			}.build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.NVLAN != 6 || f.VLANs[MaxVLAN-1].VID != MaxVLAN {
					t.Errorf("NVLAN %d %+v", f.NVLAN, f.VLANs)
				}
			},
		},
		{
			name: "HSR после VLAN",
			data: oneVLAN(frameSpec{
				hsr:  &hsrSpec{path: 0x3, seq: 4242, lsdu: -1},
				apdu: savPdu(1, asdu9_2LE("H", 1, 8)),
			}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				h := f.HSR
				if !h.Present || h.Path != 3 || h.SeqNr != 4242 || !h.LSDUOK ||
					int(h.LSDUSize) != len(data)-18 {
					t.Errorf("HSR %+v", h)
				}
				if f.EtherType != EtherTypeSV || f.PayloadLen != len(data)-24 {
					t.Errorf("EtherType %X PayloadLen %d", f.EtherType, f.PayloadLen)
				}
			},
		},
		{
			name: "HSR неверный LSDUsize",
			data: frameSpec{
				hsr:  &hsrSpec{path: 1, lsdu: 10},
				apdu: savPdu(1, asdu9_2LE("H", 1, 8)),
			}.build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.HSR.Present || f.HSR.LSDUOK || f.HSR.LSDUSize != 10 {
					t.Errorf("HSR %+v", f.HSR)
				}
			},
		},
		{
			name: "другой EtherType",
			data: append(append(append([]byte{}, testDst[:]...), testSrc[:]...), 0x08, 0x00, 0x45, 0, 0, 0),
			err:  ErrNotSV,
			check: func(t *testing.T, f *Frame, data []byte) {
				if f.EtherType != 0x0800 {
					t.Errorf("EtherType %X", f.EtherType)
				}
			},
		},
		{name: "пустой кадр", data: nil, err: ErrShort},
		{name: "13 байт", data: make([]byte, 13), err: ErrShort},
		{
			name: "обрезан на VLAN",
			data: realEth0().build()[:15],
			err:  ErrShort,
		},
		{
			name: "обрезан на HSR",
			data: frameSpec{hsr: &hsrSpec{lsdu: -1}, apdu: savPdu(1)}.build()[:17],
			err:  ErrShort,
		},
		{
			name: "обрезан на заголовке SV",
			data: realEth0().build()[:18+7],
			err:  ErrShort,
		},
	}
}

func trailerCases() []decodeCase {
	return []decodeCase{
		{
			name: "FCS после RCT",
			data: func() []byte { s := realEth0(); s.fcs = true; return s.build() }(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				p := f.PRP
				if !p.Present || !p.AfterFCS || !p.LSDUOK || p.LSDUExpected != len(data)-4-18 {
					t.Errorf("PRP %+v", p)
				}
			},
		},
		{
			name: "паддинг перед RCT",
			data: oneVLAN(frameSpec{
				apdu: savPdu(1, tlv(0x30, tlv(0x80, []byte("P")), tlv(0x82, u16(1)),
					tlv(0x83, u32(1)), tlv(0x85, []byte{0}), tlv(0x87))),
				pad: 12,
				rct: &rctSpec{lan: 0xB, lsdu: -1},
			}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.PRP.Present || f.PRP.LanID != 0xB || !f.PRP.LSDUOK {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "паддинг без RCT и FCS",
			data: oneVLAN(frameSpec{apdu: savPdu(1, asdu9_2LE("P", 1, 1)), pad: 20}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.PRP.Present {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "суффикс 88FB внутри PDU — не трейлер",
			data: func() []byte {
				// seqData оканчивается на 88 FB, трейлера нет: RCT лёг бы в PDU.
				a := tlv(0x30, tlv(0x80, []byte("S")), tlv(0x82, u16(1)),
					tlv(0x83, u32(1)), tlv(0x85, []byte{1}), tlv(0x87, []byte{1, 2, 3, 4, 0xA0, 0x10, 0x88, 0xFB}))
				return oneVLAN(frameSpec{apdu: savPdu(1, a)}).build()
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.PRP.Present {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "неверный LSDUsize",
			data: func() []byte { s := realEth0(); s.rct.lsdu = 50; return s.build() }(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, PRPLSDUBad)
				if f.PRP.LSDUOK || f.PRP.LSDUSize != 50 {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "LanId не A/B сохраняется",
			data: func() []byte { s := realEth0(); s.rct.lan = 0x3; return s.build() }(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.PRP.Present || f.PRP.LanID != 0x3 {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			// Дефект C4 [03]: LSDU ≥ 256 даёт младший полубайт байта tail[-4] ≠ 0.
			name: "noASDU 8, LSDU ≥ 256, LanId B (C4)",
			data: oneVLAN(frameSpec{
				apdu: savPdu(8, manyASDU(8)...),
				rct:  &rctSpec{lan: 0xB, lsdu: -1},
				fcs:  true,
			}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				p := f.PRP
				if !p.Present || p.LanID != 0xB || !p.LSDUOK || !p.AfterFCS || p.LSDUSize < 256 {
					t.Errorf("PRP %+v", p)
				}
			},
		},
	}
}

func berCases() []decodeCase {
	fixed := []decodeCase{
		{
			name: "длинная форма длин 0x81/0x82/0x83",
			data: oneVLAN(frameSpec{
				apdu: tlvLong(0x60, 3,
					tlvLong(0x80, 1, []byte{1}),
					tlvLong(0xA2, 2, tlvLong(0x30, 1,
						tlvLong(0x80, 2, []byte("LONG")),
						tlv(0x82, u16(7)), tlv(0x83, u32(1)), tlv(0x85, []byte{1}),
						tlvLong(0x87, 1, seqData(8))))),
				rct: &rctSpec{lan: 0xA, lsdu: -1},
			}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if len(f.ASDUs) != 1 || string(f.ASDUs[0].SvID) != "LONG" ||
					f.ASDUs[0].SmpCnt != 7 || len(f.ASDUs[0].SeqData) != 64 {
					t.Errorf("ASDU %+v", f.ASDUs)
				}
			},
		},
		{
			name: "разные svID в кадре",
			data: oneVLAN(frameSpec{apdu: savPdu(2,
				asdu9_2LE("AME7", 10, 4), asdu9_2LE("AME8", 20, 8))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if len(f.ASDUs) != 2 || string(f.ASDUs[0].SvID) != "AME7" ||
					string(f.ASDUs[1].SvID) != "AME8" || f.ASDUs[1].SmpCnt != 20 ||
					len(f.ASDUs[0].SeqData) != 32 {
					t.Errorf("ASDU %+v", f.ASDUs)
				}
			},
		},
		{
			name: "security 0x81",
			data: oneVLAN(frameSpec{apdu: tlv(0x60, tlv(0x80, []byte{1}),
				tlv(0x81, []byte{1, 2, 3}), tlv(0xA2, asdu9_2LE("S", 1, 1)))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.HasSecurity || f.UnknownTags != 0 || len(f.ASDUs) != 1 {
					t.Errorf("security %v unknown %d", f.HasSecurity, f.UnknownTags)
				}
			},
		},
		{
			name: "security 0xA1",
			data: oneVLAN(frameSpec{apdu: tlv(0x60, tlv(0x80, []byte{1}),
				tlv(0xA1, tlv(0x04, []byte{9, 9})), tlv(0xA2, asdu9_2LE("S", 1, 1)))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.HasSecurity || f.UnknownTags != 0 || len(f.ASDUs) != 1 {
					t.Errorf("security %v unknown %d", f.HasSecurity, f.UnknownTags)
				}
			},
		},
		{
			name: "незнакомые теги в savPdu и ASDU",
			data: oneVLAN(frameSpec{apdu: tlv(0x60, tlv(0x80, []byte{2}),
				tlv(0x9F, []byte{1}), tlv(0xA2,
					tlv(0x30, tlv(0x80, []byte("U")), tlv(0x82, u16(1)), tlv(0x83, u32(1)),
						tlv(0x85, []byte{1}), tlv(0x87, seqData(1)), tlv(0x8A, []byte{1}), tlv(0xBF, nil)),
					asdu9_2LE("V", 2, 1)),
				tlv(0x05, nil))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.UnknownTags != 4 || len(f.ASDUs) != 2 || f.ASDUs[0].Unknown != 2 ||
					f.ASDUs[1].Unknown != 0 {
					t.Errorf("unknown %d %+v", f.UnknownTags, f.ASDUs)
				}
			},
		},
	}
	counts := []int{2, 6, 8, 300}
	cases := make([]decodeCase, 0, len(fixed)+len(counts))
	cases = append(cases, fixed...)
	for _, n := range counts {
		cases = append(cases, decodeCase{
			name: "noASDU " + itoa(n),
			data: oneVLAN(frameSpec{
				apdu: savPdu(n, manyASDU(n)...),
				rct:  &rctSpec{lan: 0xA, lsdu: -1},
			}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				if n == 300 {
					// LSDU > 4095 не помещается в 12 бит: PRP_LSDU_BAD ожидаем.
					onlyProblem(t, f, PRPLSDUBad)
				} else {
					ok(t, f)
				}
				if f.NoASDU != n || len(f.ASDUs) != n || f.ASDUs[n-1].SmpCnt != uint16(n-1) {
					t.Errorf("noASDU %d ASDU %d", f.NoASDU, len(f.ASDUs))
				}
			},
		})
	}
	return cases
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func asduCases() []decodeCase {
	full := func(smpModLen int) func(t *testing.T, f *Frame, data []byte) {
		return func(t *testing.T, f *Frame, data []byte) {
			ok(t, f)
			a := f.ASDUs[0]
			if string(a.SvID) != "FULL" || string(a.DatSet) != "LD0/LLN0$MSVCB01" ||
				a.SmpCnt != 3999 || a.ConfRev != 0x01020304 ||
				!bytes.Equal(a.RefrTm, []byte{1, 2, 3, 4, 5, 6, 7, 8}) ||
				a.SmpSynch != 2 || a.SmpRate != 4000 || !a.HasSmpRate() ||
				a.SmpMod != 1 || int(a.SmpModLen) != smpModLen ||
				!bytes.Equal(a.GmIdentity, []byte{0xA, 0xB, 0xC, 0xFF, 0xFE, 1, 2, 3}) ||
				len(a.SeqData) != 64 {
				t.Errorf("ASDU %+v", a)
			}
			if a.Tags.String() != "80 81 82 83 84 85 86 87 88 89" {
				t.Errorf("теги %s", a.Tags)
			}
		}
	}
	return []decodeCase{
		{
			name:  "все опциональные поля, smpMod 2 байта",
			data:  oneVLAN(frameSpec{apdu: savPdu(1, fullASDU(2))}).build(),
			check: full(2),
		},
		{
			name:  "smpMod 1 байт",
			data:  oneVLAN(frameSpec{apdu: savPdu(1, fullASDU(1))}).build(),
			check: full(1),
		},
		{
			name: "Simulate и Reserved",
			data: oneVLAN(frameSpec{
				res1: 0x8001, res2: 0x1234,
				apdu: savPdu(1, asdu9_2LE("S", 1, 1)),
			}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.Simulate || f.Reserved1 != 0x8001 || f.Reserved2 != 0x1234 {
					t.Errorf("Reserved %X %X %v", f.Reserved1, f.Reserved2, f.Simulate)
				}
			},
		},
	}
}

func corruptCases() []decodeCase {
	fixed := []decodeCase{
		{
			name: "Length < 8",
			data: oneVLAN(frameSpec{length: 7, apdu: savPdu(1, asdu9_2LE("L", 1, 1))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
				if f.Length != 7 || len(f.ASDUs) != 0 || f.NVLAN != 1 {
					t.Errorf("Length %d ASDU %d", f.Length, len(f.ASDUs))
				}
			},
		},
		{
			name: "Length > payload",
			data: realEth0().build()[:60],
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
				if len(f.ASDUs) != 0 || f.PRP.Present || f.PayloadLen != 60-18 {
					t.Errorf("ASDU %d PRP %+v", len(f.ASDUs), f.PRP)
				}
			},
		},
		{
			name: "noASDU ≠ числу ASDU",
			data: oneVLAN(frameSpec{apdu: savPdu(2, asdu9_2LE("M", 1, 1))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, NoASDUMismatch)
				if f.NoASDU != 2 || len(f.ASDUs) != 1 {
					t.Errorf("noASDU %d ASDU %d", f.NoASDU, len(f.ASDUs))
				}
			},
		},
		{
			name: "нет noASDU",
			data: oneVLAN(frameSpec{apdu: tlv(0x60, tlv(0xA2, asdu9_2LE("M", 1, 1)))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, NoASDUMismatch)
			},
		},
		{
			name: "savPdu не 0x60",
			data: oneVLAN(frameSpec{apdu: tlv(0x61, tlv(0x80, []byte{1}),
				tlv(0xA2, asdu9_2LE("M", 1, 1)))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
				if len(f.ASDUs) != 0 {
					t.Errorf("ASDU %d", len(f.ASDUs))
				}
			},
		},
		{
			name: "нет seqASDU",
			data: oneVLAN(frameSpec{apdu: tlv(0x60, tlv(0x80, []byte{1}))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "длина savPdu за границей PDU",
			data: func() []byte {
				apdu := savPdu(1, asdu9_2LE("B", 1, 1))
				apdu[1] += 5
				return oneVLAN(frameSpec{apdu: apdu, pad: 10}).build()
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "длина seqASDU за границей savPdu",
			data: func() []byte {
				apdu := savPdu(1, asdu9_2LE("B", 1, 1))
				apdu[6]++ // длина 0xA2
				return oneVLAN(frameSpec{apdu: apdu}).build()
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "длина поля за границей ASDU",
			data: func() []byte {
				a := asdu9_2LE("B", 1, 1)
				a[len(a)-9]++ // длина seqData
				return oneVLAN(frameSpec{apdu: savPdu(2, a, asdu9_2LE("C", 2, 1))}).build()
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				if f.Problems != 0 {
					t.Errorf("проблемы %b", f.Problems)
				}
				if len(f.ASDUs) != 2 || f.ASDUs[0].Valid || !f.ASDUs[1].Valid ||
					string(f.ASDUs[1].SvID) != "C" {
					t.Errorf("ASDU %+v", f.ASDUs)
				}
			},
		},
		{
			name: "неверная форма длины 0x84",
			data: oneVLAN(frameSpec{apdu: []byte{0x60, 0x84, 0, 0, 0, 1, 0}}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "нет обязательного smpCnt",
			data: oneVLAN(frameSpec{apdu: savPdu(1, tlv(0x30, tlv(0x80, []byte("N")),
				tlv(0x83, u32(1)), tlv(0x85, []byte{1}), tlv(0x87, seqData(1))))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, ASDUFieldSize)
				a := f.ASDUs[0]
				if a.Valid || a.BadTag != 0x82 || a.BadLen != 0 {
					t.Errorf("ASDU %+v", a)
				}
			},
		},
	}
	sizes := []struct {
		tag byte
		len int
	}{
		{0x82, 1},
		{0x82, 3},
		{0x83, 1},
		{0x83, 5},
		{0x84, 7},
		{0x84, 9},
		{0x85, 0},
		{0x85, 2},
		{0x86, 1},
		{0x86, 4},
		{0x88, 0},
		{0x88, 3},
		{0x89, 7},
		{0x89, 9},
	}
	cases := make([]decodeCase, 0, len(fixed)+len(sizes))
	cases = append(cases, fixed...)
	for _, s := range sizes {
		cases = append(cases, decodeCase{
			name: "неверный размер " + hexByte(s.tag) + " = " + itoa(s.len),
			data: oneVLAN(frameSpec{apdu: savPdu(2,
				asduWith(s.tag, make([]byte, s.len)), asdu9_2LE("OK", 1, 1))}).build(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, ASDUFieldSize)
				a := f.ASDUs[0]
				if a.Valid || a.BadTag != s.tag || a.BadLen != s.len || !a.Tags.Has(s.tag) {
					t.Errorf("ASDU %+v", a)
				}
				if !f.ASDUs[1].Valid {
					t.Errorf("второй ASDU невалиден")
				}
			},
		})
	}
	return cases
}

func hexByte(b byte) string {
	const hex = "0123456789ABCDEF"
	return string([]byte{hex[b>>4], hex[b&0xF]})
}

// TestDecodeReset проверяет, что поля предыдущего кадра не протекают
// в следующий, а ёмкость ASDUs сохраняется.
func TestDecodeReset(t *testing.T) {
	var f Frame
	for _, tc := range decodeCases() {
		_ = f.Decode(fullFrame())
		var fresh Frame
		errReused := f.Decode(tc.data)
		errFresh := fresh.Decode(tc.data)
		if !errors.Is(errReused, errFresh) {
			t.Fatalf("%s: ошибки %v и %v", tc.name, errReused, errFresh)
		}
		if !framesEqual(&f, &fresh) {
			t.Errorf("%s: переиспользованный кадр отличается:\n%+v\n%+v", tc.name, f, fresh)
		}
	}
}

// fullFrame — кадр, заполняющий как можно больше полей Frame.
func fullFrame() []byte {
	return frameSpec{
		tpids: []uint16{EtherTypeQinQ, EtherTypeVLAN},
		tcis:  []uint16{0xFFFF, 0xFFFF},
		res1:  0xFFFF, res2: 0xFFFF, appid: 0xFFFF,
		apdu: tlv(0x60, tlv(0x80, []byte{9}), tlv(0xA1, nil), tlv(0x9F, nil),
			tlv(0xA2, append(append(fullASDU(2), fullASDU(1)...), manyASDU(8)[0]...))),
		rct: &rctSpec{seq: 0xFFFF, lan: 0xF, lsdu: 1},
		fcs: true,
	}.build()
}

// framesEqual сравнивает кадры без учёта ёмкости ASDUs.
func framesEqual(a, b *Frame) bool {
	x, y := *a, *b
	if len(x.ASDUs) != len(y.ASDUs) {
		return false
	}
	for i := range x.ASDUs {
		if !asduEqual(&x.ASDUs[i], &y.ASDUs[i]) {
			return false
		}
	}
	x.ASDUs, y.ASDUs = nil, nil
	return reflect.DeepEqual(x, y)
}

func asduEqual(a, b *ASDU) bool {
	eq := func(p, q []byte) bool { return (p == nil) == (q == nil) && bytes.Equal(p, q) }
	return eq(a.SvID, b.SvID) && eq(a.DatSet, b.DatSet) && eq(a.RefrTm, b.RefrTm) &&
		eq(a.GmIdentity, b.GmIdentity) && eq(a.SeqData, b.SeqData) &&
		a.SmpCnt == b.SmpCnt && a.ConfRev == b.ConfRev && a.SmpSynch == b.SmpSynch &&
		a.SmpRate == b.SmpRate && a.SmpMod == b.SmpMod && a.SmpModLen == b.SmpModLen &&
		a.Tags == b.Tags && a.Unknown == b.Unknown && a.Valid == b.Valid &&
		a.BadTag == b.BadTag && a.BadLen == b.BadLen
}

func TestProblemCode(t *testing.T) {
	want := map[Problem]string{
		SVLengthBad: "SV_LENGTH_BAD", ASDUFieldSize: "ASDU_FIELD_SIZE",
		NoASDUMismatch: "NOASDU_MISMATCH", PRPLSDUBad: "PRP_LSDU_BAD", 200: "UNKNOWN",
	}
	for p, code := range want {
		if p.Code() != code {
			t.Errorf("%d: %s, ожидалось %s", p, p.Code(), code)
		}
	}
}
