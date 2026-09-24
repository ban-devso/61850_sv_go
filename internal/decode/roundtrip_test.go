package decode

import (
	"bytes"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// roundTripCase — поток svtest.Generate для кругового прохода.
type roundTripCase struct {
	name string
	cfg  svtest.StreamConfig
}

// fullTemplate — шаблон кадра со всеми опциональными полями ASDU, Simulate
// и длинной формой длин BER.
func fullTemplate() *svtest.Frame {
	return &svtest.Frame{
		Simulate: true,
		LongForm: true,
		ASDUs: []svtest.ASDU{{
			DatSet:     new("LD0/LLN0$MSVCB01"),
			RefrTm:     []byte{1, 2, 3, 4, 5, 6, 7, 8},
			SmpRate:    new(uint16(4000)),
			SmpMod:     new(uint16(0)),
			GmIdentity: []byte{0xA, 0xB, 0xC, 0xFF, 0xFE, 1, 2, 3},
		}},
	}
}

func roundTripCases() []roundTripCase {
	le := svtest.StreamLE("MU01", 20)
	le.StartSmpCnt = 3990 // перенос smpCnt через Rate

	return []roundTripCase{
		{name: "4000/1 PRP A/B", cfg: le},
		{
			name: "4800/2 два VLAN FCS без PRP",
			cfg: svtest.StreamConfig{
				SvID: "MU4800", APPID: 0x4001, Rate: 4800, NoASDU: 2, Channels: 8,
				VLANs:    []svtest.VLAN{{Priority: 5, VID: 100}, {Priority: 4, DEI: true, VID: 7}},
				SmpSynch: 2, ConfRev: 3, StartSmpCnt: 4790, Frames: 12,
				Template: &svtest.Frame{FCS: true},
			},
		},
		{
			name: "12800/8 PRP A паддинг FCS",
			cfg: svtest.StreamConfig{
				SvID: "MU12800", APPID: 0x4000, Rate: 12800, NoASDU: 8, Channels: 8,
				VLANs:    []svtest.VLAN{{Priority: 6, VID: 2}},
				SmpSynch: 1, ConfRev: 1, StartSmpCnt: 12784, Frames: 6,
				PRP:      &svtest.PRPConfig{Lans: []uint8{svtest.LanA}, SeqStart: 100},
				Template: &svtest.Frame{Padding: 10, FCS: true},
			},
		},
		{
			name: "14400/6 HSR без VLAN",
			cfg: svtest.StreamConfig{
				SvID: "MU14400", APPID: 0x4002, Rate: 14400, NoASDU: 6, Channels: 6,
				SmpSynch: 0, ConfRev: 0x01020304, Frames: 8,
				Template: &svtest.Frame{HSR: &svtest.HSR{Path: 1, SeqNr: 65530, LSDUSize: -1}},
			},
		},
		{
			name: "все опциональные поля Simulate LongForm LAN B",
			cfg: svtest.StreamConfig{
				SvID: "FULL", APPID: 0x4000, Rate: 4000, NoASDU: 2, Channels: 3,
				VLANs:    []svtest.VLAN{{Priority: 4}},
				SmpSynch: 2, ConfRev: 7, Frames: 6,
				PRP:      &svtest.PRPConfig{Lans: []uint8{svtest.LanB}, SeqStart: 65534},
				Template: fullTemplate(),
			},
		},
	}
}

// TestDecodeRoundTrip проверяет, что кадры svtest.Generate после Decode дают
// исходные значения полей.
func TestDecodeRoundTrip(t *testing.T) {
	for _, tc := range roundTripCases() {
		t.Run(tc.name, func(t *testing.T) {
			pkts := svtest.Generate(tc.cfg)
			if len(pkts) == 0 {
				t.Fatal("нет кадров")
			}
			// Адреса по умолчанию — как у Generate.
			cfg := tc.cfg
			if cfg.Dst == (svtest.MAC{}) {
				cfg.Dst = svtest.DstMAC
			}
			if cfg.Src == (svtest.MAC{}) {
				cfg.Src = svtest.SrcMAC
			}
			var f Frame
			for i := range pkts {
				p := &pkts[i]
				if err := f.Decode(p.Data); err != nil {
					t.Fatalf("кадр %d: %v", i, err)
				}
				checkRoundTrip(t, &cfg, p, &f)
				if t.Failed() {
					t.Fatalf("кадр %d (индекс %d, LAN %X)", i, p.Index, p.Lan)
				}
			}
		})
	}
}

func checkRoundTrip(t *testing.T, cfg *svtest.StreamConfig, p *svtest.Packet, f *Frame) {
	t.Helper()
	ok(t, f)
	tmpl := cfg.Template
	if tmpl == nil {
		tmpl = &svtest.Frame{}
	}
	if f.Dst != [6]byte(cfg.Dst) || f.Src != [6]byte(cfg.Src) || f.APPID != cfg.APPID ||
		f.Simulate != tmpl.Simulate {
		t.Errorf("MAC %x %x APPID %X Simulate %v", f.Dst, f.Src, f.APPID, f.Simulate)
	}
	checkVLANs(t, cfg.VLANs, f)
	checkTrailer(t, cfg, tmpl, p, f)
	if f.NoASDU != cfg.NoASDU || len(f.ASDUs) != cfg.NoASDU {
		t.Fatalf("noASDU %d, ASDU %d, ожидалось %d", f.NoASDU, len(f.ASDUs), cfg.NoASDU)
	}
	for j := range f.ASDUs {
		a := &f.ASDUs[j]
		smpCnt := (cfg.StartSmpCnt + p.Index*cfg.NoASDU + j) % cfg.Rate
		if string(a.SvID) != cfg.SvID || int(a.SmpCnt) != smpCnt ||
			a.ConfRev != cfg.ConfRev || a.SmpSynch != cfg.SmpSynch {
			t.Errorf("ASDU %d: svID %q smpCnt %d confRev %d smpSynch %d, ожидалось smpCnt %d",
				j, a.SvID, a.SmpCnt, a.ConfRev, a.SmpSynch, smpCnt)
		}
		if !bytes.Equal(a.SeqData, svtest.SeqData(cfg.Channels)) {
			t.Errorf("ASDU %d: каналов %d, ожидалось %d", j, len(a.SeqData)/8, cfg.Channels)
		}
		if len(tmpl.ASDUs) > 0 {
			checkOptional(t, &tmpl.ASDUs[0], a)
		}
	}
}

func checkVLANs(t *testing.T, want []svtest.VLAN, f *Frame) {
	t.Helper()
	if f.NVLAN != len(want) {
		t.Fatalf("NVLAN %d, ожидалось %d", f.NVLAN, len(want))
	}
	for i, v := range want {
		got := f.VLANs[i]
		if got.TPID != EtherTypeVLAN || got.Priority != v.Priority || got.DEI != v.DEI ||
			got.VID != v.VID {
			t.Errorf("VLAN %d: %+v, ожидалось %+v", i, got, v)
		}
	}
}

func checkTrailer(t *testing.T, cfg *svtest.StreamConfig, tmpl *svtest.Frame, p *svtest.Packet, f *Frame) {
	t.Helper()
	if cfg.PRP != nil {
		r := f.PRP
		if !r.Present || r.SeqNr != p.Seq || r.LanID != p.Lan || !r.LSDUOK || r.AfterFCS != tmpl.FCS {
			t.Errorf("PRP %+v, ожидалось SeqNr %d LAN %X FCS %v", r, p.Seq, p.Lan, tmpl.FCS)
		}
	} else if f.PRP.Present {
		t.Errorf("лишний PRP %+v", f.PRP)
	}
	if h := tmpl.HSR; h != nil {
		seq := h.SeqNr + uint16(p.Index)
		if !f.HSR.Present || f.HSR.Path != h.Path || f.HSR.SeqNr != seq || !f.HSR.LSDUOK {
			t.Errorf("HSR %+v, ожидалось Path %d SeqNr %d", f.HSR, h.Path, seq)
		}
	} else if f.HSR.Present {
		t.Errorf("лишний HSR %+v", f.HSR)
	}
}

func checkOptional(t *testing.T, want *svtest.ASDU, a *ASDU) {
	t.Helper()
	if want.DatSet != nil && string(a.DatSet) != *want.DatSet {
		t.Errorf("datSet %q", a.DatSet)
	}
	if !bytes.Equal(a.RefrTm, want.RefrTm) || !bytes.Equal(a.GmIdentity, want.GmIdentity) {
		t.Errorf("refrTm %x gmIdentity %x", a.RefrTm, a.GmIdentity)
	}
	if want.SmpRate != nil && (!a.HasSmpRate() || a.SmpRate != *want.SmpRate) {
		t.Errorf("smpRate %d", a.SmpRate)
	}
	if want.SmpMod != nil && (a.SmpModLen != 2 || a.SmpMod != *want.SmpMod) {
		t.Errorf("smpMod %d длина %d", a.SmpMod, a.SmpModLen)
	}
}
