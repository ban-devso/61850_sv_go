package decode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Кадры строит svtest; декодер сверяется с полями описания кадра.
// Случаи, которые svtest не кодирует (QinQ, отсутствие обязательных полей,
// длины BER 0x82/0x83 и 0x84), задаются явными байтами или правкой
// байтов готового кадра.

// apduOff — смещение savPdu в кадре с одним тегом VLAN:
// MAC 12 + VLAN 4 + EtherType 2 + заголовок SV 8.
const apduOff = 26

// asduLE — ASDU как на реальных дампах: теги 80 82 83 85 87, confRev 1,
// smpSynch 1, nch каналов.
func asduLE(svID string, smpCnt uint16, nch int) svtest.ASDU {
	return svtest.ASDU{
		SvID:     svID,
		SmpCnt:   smpCnt,
		ConfRev:  1,
		SmpSynch: 1,
		SeqData:  svtest.SeqData(nch),
	}
}

// oneVLAN — кадр с тегом VLAN как на реальных дампах (priority 6, VID 2)
// и заданными ASDU, без RCT.
func oneVLAN(asdus ...svtest.ASDU) svtest.Frame {
	return svtest.Frame{
		Dst:    svtest.DstMAC,
		Src:    svtest.SrcMAC,
		VLANs:  []svtest.VLAN{{Priority: 6, VID: 2}},
		APPID:  0x4000,
		NoASDU: -1,
		Length: -1,
		ASDUs:  asdus,
	}
}

// realEth0 — кадр как в eth0 реальных дампов: VLAN, 9-2LE, 8 каналов, RCT LAN A.
func realEth0() svtest.Frame {
	f := oneVLAN(asduLE("AMU1", 1234, 8))
	f.PRP = &svtest.PRP{SeqNr: 777, LanID: svtest.LanA, LSDUSize: -1}
	return f
}

// fullASDU — ASDU со всеми опциональными полями.
func fullASDU(smpModLen int) svtest.ASDU {
	return svtest.ASDU{
		SvID:       "FULL",
		DatSet:     new("LD0/LLN0$MSVCB01"),
		SmpCnt:     3999,
		ConfRev:    0x01020304,
		RefrTm:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
		SmpSynch:   2,
		SmpRate:    new(uint16(4000)),
		SeqData:    svtest.SeqData(8),
		SmpMod:     new(uint16(1)),
		SmpModLen:  smpModLen,
		GmIdentity: []byte{0xA, 0xB, 0xC, 0xFF, 0xFE, 1, 2, 3},
	}
}

func manyASDU(n int) []svtest.ASDU {
	a := make([]svtest.ASDU, n)
	for i := range a {
		a[i] = asduLE("AME1", uint16(i), 8)
	}
	return a
}

// encode кодирует кадр после правки mod (nil — без правки).
func encode(f svtest.Frame, mod func(f *svtest.Frame)) []byte {
	if mod != nil {
		mod(&f)
	}
	return f.Encode()
}

// withAPDU — кадр с одним тегом VLAN и произвольным savPdu (явные байты);
// Length = 8 + len(apdu).
func withAPDU(apdu []byte) []byte {
	b := encode(oneVLAN(), nil)[:apduOff]
	binary.BigEndian.PutUint16(b[apduOff-6:], uint16(svHeaderLen+len(apdu)))
	return append(b, apdu...)
}

// setTPID заменяет TPID i-го тега VLAN (svtest пишет только 0x8100).
func setTPID(b []byte, i int, tpid uint16) []byte {
	binary.BigEndian.PutUint16(b[macHeaderLen-2+vlanTagLen*i:], tpid)
	return b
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
			data: encode(realEth0(), nil),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.Dst != [6]byte(svtest.DstMAC) || f.Src != [6]byte(svtest.SrcMAC) {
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
					a.SmpSynch != 1 || !bytes.Equal(a.SeqData, svtest.SeqData(8)) {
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
			data: encode(oneVLAN(asduLE("AMU1", 1, 3)), nil),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.PRP.Present || int(f.Length) != f.PayloadLen || len(f.ASDUs) != 1 {
					t.Errorf("PRP %+v Length %d", f.PRP, f.Length)
				}
			},
		},
		{
			name: "без VLAN",
			data: encode(oneVLAN(asduLE("A", 1, 4)), func(f *svtest.Frame) { f.VLANs = nil }),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if _, has := f.VID(); has || f.NVLAN != 0 {
					t.Errorf("NVLAN %d", f.NVLAN)
				}
			},
		},
		{
			name: "QinQ 0x88A8 + 0x8100",
			data: setTPID(encode(oneVLAN(asduLE("Q", 1, 8)), func(f *svtest.Frame) {
				f.VLANs = []svtest.VLAN{{Priority: 3, DEI: true, VID: 100}, {Priority: 5, VID: 4095}}
				f.PRP = &svtest.PRP{LanID: svtest.LanB, LSDUSize: -1}
			}), 0, EtherTypeQinQ),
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
			data: encode(oneVLAN(asduLE("Q", 1, 1)), func(f *svtest.Frame) {
				f.VLANs = []svtest.VLAN{{VID: 1}, {VID: 2}, {VID: 3}, {VID: 4}, {VID: 5}, {VID: 6}}
				f.PRP = &svtest.PRP{LanID: svtest.LanA, LSDUSize: -1}
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.NVLAN != 6 || f.VLANs[MaxVLAN-1].VID != MaxVLAN {
					t.Errorf("NVLAN %d %+v", f.NVLAN, f.VLANs)
				}
			},
		},
		{
			name: "HSR после VLAN",
			data: encode(oneVLAN(asduLE("H", 1, 8)), func(f *svtest.Frame) {
				f.HSR = &svtest.HSR{Path: 3, SeqNr: 4242, LSDUSize: -1}
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				h := f.HSR
				if !h.Present || h.Path != 3 || h.SeqNr != 4242 || !h.LSDUOK ||
					int(h.LSDUSize) != len(data)-18 || h.LSDUExpected != len(data)-18 {
					t.Errorf("HSR %+v", h)
				}
				if f.EtherType != EtherTypeSV || f.PayloadLen != len(data)-24 {
					t.Errorf("EtherType %X PayloadLen %d", f.EtherType, f.PayloadLen)
				}
			},
		},
		{
			name: "HSR неверный LSDUsize",
			data: encode(oneVLAN(asduLE("H", 1, 8)), func(f *svtest.Frame) {
				f.VLANs = nil
				f.HSR = &svtest.HSR{Path: 1, LSDUSize: 10}
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.HSR.Present || f.HSR.LSDUOK || f.HSR.LSDUSize != 10 || f.HSR.LSDUExpected != len(data)-14 {
					t.Errorf("HSR %+v", f.HSR)
				}
			},
		},
		{
			name: "другой EtherType",
			data: slices.Concat(svtest.DstMAC[:], svtest.SrcMAC[:], []byte{0x08, 0x00, 0x45, 0, 0, 0}),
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
			data: encode(realEth0(), nil)[:15],
			err:  ErrShort,
		},
		{
			name: "обрезан на HSR",
			data: encode(oneVLAN(), func(f *svtest.Frame) {
				f.VLANs = nil
				f.HSR = &svtest.HSR{LSDUSize: -1}
			})[:17],
			err: ErrShort,
		},
		{
			name: "обрезан на заголовке SV",
			data: encode(realEth0(), nil)[:18+7],
			err:  ErrShort,
		},
	}
}

func trailerCases() []decodeCase {
	return []decodeCase{
		{
			name: "FCS после RCT",
			data: encode(realEth0(), func(f *svtest.Frame) { f.FCS = true }),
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
			data: encode(oneVLAN(svtest.ASDU{SvID: "P", SmpCnt: 1, ConfRev: 1}), func(f *svtest.Frame) {
				f.Padding = 12
				f.PRP = &svtest.PRP{LanID: svtest.LanB, LSDUSize: -1}
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.PRP.Present || f.PRP.LanID != 0xB || !f.PRP.LSDUOK {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "паддинг без RCT и FCS",
			data: encode(oneVLAN(asduLE("P", 1, 1)), func(f *svtest.Frame) { f.Padding = 20 }),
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
				a := asduLE("S", 1, 0)
				a.SeqData = []byte{1, 2, 3, 4, 0xA0, 0x10, 0x88, 0xFB}
				return encode(oneVLAN(a), nil)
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
			data: encode(realEth0(), func(f *svtest.Frame) { f.PRP.LSDUSize = 50 }),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, PRPLSDUBad)
				if f.PRP.LSDUOK || f.PRP.LSDUSize != 50 {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "LanId не A/B сохраняется",
			data: encode(realEth0(), func(f *svtest.Frame) { f.PRP.LanID = 0x3 }),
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
			data: encode(oneVLAN(manyASDU(8)...), func(f *svtest.Frame) {
				f.PRP = &svtest.PRP{LanID: svtest.LanB, LSDUSize: -1}
				f.FCS = true
			}),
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

// longFormAPDU — savPdu с длинными формами длин 0x83 (savPdu), 0x82 (seqASDU,
// svID) и 0x81 (noASDU, ASDU, seqData); svtest такие не кодирует.
func longFormAPDU() []byte {
	return slices.Concat([]byte{
		0x60, 0x83, 0x00, 0x00, 0x63,
		0x80, 0x81, 0x01, 0x01,
		0xA2, 0x82, 0x00, 0x5B,
		0x30, 0x81, 0x58,
		0x80, 0x82, 0x00, 0x04, 'L', 'O', 'N', 'G',
		0x82, 0x02, 0x00, 0x07,
		0x83, 0x04, 0x00, 0x00, 0x00, 0x01,
		0x85, 0x01, 0x01,
		0x87, 0x81, 0x40,
	}, svtest.SeqData(8))
}

func berCases() []decodeCase {
	longCheck := func(t *testing.T, f *Frame) {
		t.Helper()
		ok(t, f)
		if len(f.ASDUs) != 1 || string(f.ASDUs[0].SvID) != "LONG" ||
			f.ASDUs[0].SmpCnt != 7 || len(f.ASDUs[0].SeqData) != 64 {
			t.Errorf("ASDU %+v", f.ASDUs)
		}
	}
	fixed := []decodeCase{
		{
			name: "длинная форма длин 0x81 (LongForm)",
			data: encode(oneVLAN(asduLE("LONG", 7, 8)), func(f *svtest.Frame) {
				f.LongForm = true
				f.PRP = &svtest.PRP{LanID: svtest.LanA, LSDUSize: -1}
			}),
			check: func(t *testing.T, f *Frame, data []byte) { longCheck(t, f) },
		},
		{
			name: "длинная форма длин 0x81/0x82/0x83",
			data: func() []byte {
				// RCT дописывается к кадру вручную: LSDU = len − 14 − 4 + 6.
				b := withAPDU(longFormAPDU())
				lsdu := len(b) + 6 - macHeaderLen - vlanTagLen
				b = binary.BigEndian.AppendUint16(b, 0)
				b = binary.BigEndian.AppendUint16(b, 0xA<<12|uint16(lsdu))
				return binary.BigEndian.AppendUint16(b, PRPSuffix)
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				longCheck(t, f)
				if !f.PRP.Present || !f.PRP.LSDUOK {
					t.Errorf("PRP %+v", f.PRP)
				}
			},
		},
		{
			name: "разные svID в кадре",
			data: encode(oneVLAN(asduLE("AME7", 10, 4), asduLE("AME8", 20, 8)), nil),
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
			data: encode(oneVLAN(asduLE("S", 1, 1)), func(f *svtest.Frame) {
				f.Security, f.SecurityTag = []byte{1, 2, 3}, 0x81
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.HasSecurity || f.UnknownTags != 0 || len(f.ASDUs) != 1 {
					t.Errorf("security %v unknown %d", f.HasSecurity, f.UnknownTags)
				}
			},
		},
		{
			name: "security 0xA1",
			data: encode(oneVLAN(asduLE("S", 1, 1)), func(f *svtest.Frame) {
				f.Security = []byte{0x04, 0x02, 9, 9} // вложенный OCTET STRING
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if !f.HasSecurity || f.UnknownTags != 0 || len(f.ASDUs) != 1 {
					t.Errorf("security %v unknown %d", f.HasSecurity, f.UnknownTags)
				}
			},
		},
		{
			name: "незнакомые теги в savPdu и ASDU",
			data: func() []byte {
				a := asduLE("U", 1, 1)
				a.Extra = []svtest.TLV{{Tag: 0x8A, Value: []byte{1}}, {Tag: 0xBF}}
				return encode(oneVLAN(a, asduLE("V", 2, 1)), func(f *svtest.Frame) {
					// Слот security с чужим тегом — незнакомый тег перед seqASDU.
					f.Security, f.SecurityTag = []byte{1}, 0x9F
					f.PDUExtra = []svtest.TLV{{Tag: 0x05}}
				})
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				ok(t, f)
				if f.HasSecurity || f.UnknownTags != 4 || len(f.ASDUs) != 2 ||
					f.ASDUs[0].Unknown != 2 || f.ASDUs[1].Unknown != 0 {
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
			name: "noASDU " + strconv.Itoa(n),
			data: encode(oneVLAN(manyASDU(n)...), func(f *svtest.Frame) {
				f.PRP = &svtest.PRP{LanID: svtest.LanA, LSDUSize: -1}
			}),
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
			data:  encode(oneVLAN(fullASDU(0)), nil),
			check: full(2),
		},
		{
			name:  "smpMod 1 байт",
			data:  encode(oneVLAN(fullASDU(1)), nil),
			check: full(1),
		},
		{
			name: "Simulate и Reserved",
			data: encode(oneVLAN(asduLE("S", 1, 1)), func(f *svtest.Frame) {
				f.Simulate, f.Reserved1, f.Reserved2 = true, 0x0001, 0x1234
			}),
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
			data: encode(oneVLAN(asduLE("L", 1, 1)), func(f *svtest.Frame) { f.Length = 7 }),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
				if f.Length != 7 || len(f.ASDUs) != 0 || f.NVLAN != 1 {
					t.Errorf("Length %d ASDU %d", f.Length, len(f.ASDUs))
				}
			},
		},
		{
			name: "Length > payload",
			data: encode(realEth0(), nil)[:60],
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
				if len(f.ASDUs) != 0 || f.PRP.Present || f.PayloadLen != 60-18 {
					t.Errorf("ASDU %d PRP %+v", len(f.ASDUs), f.PRP)
				}
			},
		},
		{
			name: "noASDU ≠ числу ASDU",
			data: encode(oneVLAN(asduLE("M", 1, 1)), func(f *svtest.Frame) { f.NoASDU = 2 }),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, NoASDUMismatch)
				if f.NoASDU != 2 || len(f.ASDUs) != 1 {
					t.Errorf("noASDU %d ASDU %d", f.NoASDU, len(f.ASDUs))
				}
			},
		},
		{
			// svtest всегда пишет noASDU: savPdu задан явно.
			name: "нет noASDU",
			data: withAPDU([]byte{
				0x60, 0x1E, 0xA2, 0x1C, 0x30, 0x1A,
				0x80, 0x01, 'M',
				0x82, 0x02, 0x00, 0x01,
				0x83, 0x04, 0x00, 0x00, 0x00, 0x01,
				0x85, 0x01, 0x01,
				0x87, 0x08, 0, 0, 0, 0, 0, 0, 0, 0,
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, NoASDUMismatch)
				if len(f.ASDUs) != 1 || string(f.ASDUs[0].SvID) != "M" {
					t.Errorf("ASDU %+v", f.ASDUs)
				}
			},
		},
		{
			name: "savPdu не 0x60",
			data: func() []byte {
				b := encode(oneVLAN(asduLE("M", 1, 1)), nil)
				b[apduOff] = 0x61
				return b
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
				if len(f.ASDUs) != 0 {
					t.Errorf("ASDU %d", len(f.ASDUs))
				}
			},
		},
		{
			name: "нет seqASDU",
			data: withAPDU([]byte{0x60, 0x03, 0x80, 0x01, 0x01}),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "длина savPdu за границей PDU",
			data: func() []byte {
				b := encode(oneVLAN(asduLE("B", 1, 1)), func(f *svtest.Frame) { f.Padding = 10 })
				b[apduOff+1] += 5
				return b
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "длина seqASDU за границей savPdu",
			data: func() []byte {
				// savPdu: 60 L 80 01 01 A2 L — длина seqASDU по смещению 6.
				b := encode(oneVLAN(asduLE("B", 1, 1)), nil)
				b[apduOff+6]++
				return b
			}(),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			name: "длина поля за границей ASDU",
			data: func() []byte {
				b := encode(oneVLAN(asduLE("B", 1, 1), asduLE("C", 2, 1)), nil)
				// Первое вхождение 87 08 — seqData первого ASDU.
				i := bytes.Index(b[apduOff:], []byte{tagSeqData, 0x08})
				b[apduOff+i+1]++
				return b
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
			data: withAPDU([]byte{0x60, 0x84, 0, 0, 0, 1, 0}),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, SVLengthBad)
			},
		},
		{
			// svtest всегда пишет smpCnt: savPdu задан явно.
			name: "нет обязательного smpCnt",
			data: withAPDU([]byte{
				0x60, 0x1D, 0x80, 0x01, 0x01, 0xA2, 0x18, 0x30, 0x16,
				0x80, 0x01, 'N',
				0x83, 0x04, 0x00, 0x00, 0x00, 0x01,
				0x85, 0x01, 0x01,
				0x87, 0x08, 0, 0, 0, 0, 0, 0, 0, 0,
			}),
			check: func(t *testing.T, f *Frame, data []byte) {
				onlyProblem(t, f, ASDUFieldSize)
				a := f.ASDUs[0]
				if a.Valid || a.BadTag != 0x82 || a.BadLen != 0 || a.Tags.Has(0x82) {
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
			name: "неверный размер " + strconv.FormatUint(uint64(s.tag), 16) + " = " + strconv.Itoa(s.len),
			data: encode(oneVLAN(asduWithSize(s.tag, s.len), asduLE("OK", 1, 1)), nil),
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

// asduWithSize — ASDU 9-2LE, в котором поле tag (опциональное добавляется)
// закодировано значением размера size.
func asduWithSize(tag byte, size int) svtest.ASDU {
	a := asduLE("X", 1, 2)
	switch tag {
	case tagRefrTm:
		a.RefrTm = make([]byte, 8)
	case tagSmpRate:
		a.SmpRate = new(uint16(0))
	case tagSmpMod:
		a.SmpMod = new(uint16(0))
	case tagGmIdentity:
		a.GmIdentity = make([]byte, 8)
	}
	a.FieldSize = map[byte]int{tag: size}
	return a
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
	f := svtest.Frame{
		Dst:       svtest.DstMAC,
		Src:       svtest.SrcMAC,
		VLANs:     []svtest.VLAN{{Priority: 7, DEI: true, VID: 4095}, {Priority: 7, DEI: true, VID: 4095}},
		APPID:     0xFFFF,
		Simulate:  true,
		Reserved1: 0xFFFF,
		Reserved2: 0xFFFF,
		NoASDU:    9,
		Security:  []byte{},
		ASDUs:     []svtest.ASDU{fullASDU(0), fullASDU(1), asduLE("AME1", 0, 8)},
		PDUExtra:  []svtest.TLV{{Tag: 0x9F}},
		Length:    -1,
		PRP:       &svtest.PRP{SeqNr: 0xFFFF, LanID: 0xF, LSDUSize: 1},
		FCS:       true,
	}
	return setTPID(f.Encode(), 0, EtherTypeQinQ)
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
