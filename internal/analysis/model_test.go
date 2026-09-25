package analysis

import (
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Модель [PLAN 2.1]: ключ потока, источники, интернирование svID,
// учёт кадров файла, водяной знак.

var (
	macA = svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xB8}
	macB = svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xBC}
)

// testPriority — VLAN priority потоков тестов: ожидаемое по умолчанию
// Config.VLANPriority (4, как в `dump (1)`), иначе priority 6 объектов
// [05, 11.1] давал бы VLAN_PRIORITY в каждом результате.
const testPriority = 4

// leStream — поток как на реальных дампах без RCT: 4000/1, VLAN VID 2
// (priority testPriority), APPID 0x4000, общий dst.
func leStream(svID string, src svtest.MAC, frames int) svtest.StreamConfig {
	c := svtest.StreamLE(svID, frames)
	c.Src = src
	c.VLANs = []svtest.VLAN{{Priority: testPriority, VID: 2}}
	c.PRP = nil
	return c
}

func TestStreamKey(t *testing.T) {
	type want struct {
		svID string
		src  svtest.MAC
		vid  uint16
	}
	withVID := func(c svtest.StreamConfig, vlans ...svtest.VLAN) svtest.StreamConfig {
		c.VLANs = vlans
		return c
	}
	tests := []struct {
		name    string
		streams []svtest.StreamConfig
		want    []want
		// codes — ожидаемые коды: варианты одного svID — SVID_CONFLICT
		// [02, 3.2], поток без тега — VLAN_MISSING.
		codes []Code
	}{
		{
			name: "svID и src MAC различают потоки при одинаковых APPID и dst",
			streams: []svtest.StreamConfig{
				leStream("AMU1", macA, 100),
				leStream("AMU2", macB, 100),
			},
			want: []want{{"AMU1", macA, 2}, {"AMU2", macB, 2}},
		},
		{
			name: "один src MAC с двумя svID — два потока",
			streams: []svtest.StreamConfig{
				leStream("AME7", macA, 100),
				leStream("AME8", macA, 100),
			},
			want: []want{{"AME7", macA, 2}, {"AME8", macA, 2}},
		},
		{
			name: "один svID от двух MAC — два потока",
			streams: []svtest.StreamConfig{
				leStream("AMU1", macA, 100),
				leStream("AMU1", macB, 100),
			},
			want:  []want{{"AMU1", macA, 2}, {"AMU1", macB, 2}},
			codes: []Code{CodeSvIDConflict},
		},
		{
			name: "VLAN ID различает потоки, без тега — NoVLAN",
			streams: []svtest.StreamConfig{
				withVID(leStream("AMU1", macA, 100), svtest.VLAN{Priority: testPriority, VID: 2}),
				withVID(leStream("AMU1", macA, 100), svtest.VLAN{Priority: testPriority, VID: 3}),
				withVID(leStream("AMU1", macA, 100)),
			},
			want:  []want{{"AMU1", macA, 2}, {"AMU1", macA, 3}, {"AMU1", macA, NoVLAN}},
			codes: []Code{CodeSvIDConflict, CodeVLANMissing},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pkts [][]svtest.Packet
			for _, c := range tt.streams {
				pkts = append(pkts, svtest.Generate(c))
			}
			res := run(t, DefaultConfig(), svtest.Mix(pkts...))
			if len(res.Streams) != len(tt.want) {
				t.Fatalf("потоков %d, ожидается %d: %v", len(res.Streams), len(tt.want), streamList(res))
			}
			for i, w := range tt.want {
				m := &res.Streams[i]
				k := m.Key
				if k.SvID != w.svID || k.Src != w.src || k.VID != w.vid ||
					k.APPID != 0x4000 || k.Dst != svtest.DstMAC {
					t.Errorf("поток %d: ключ %+v, ожидается %+v", i, k, w)
				}
				if m.Frames != 100 || m.ASDUs != 100 || m.Source != (Source{File: 0, LAN: LANNone}) {
					t.Errorf("поток %d: кадров %d, ASDU %d, источник %+v", i, m.Frames, m.ASDUs, m.Source)
				}
			}
			if tt.name == "LanId не A/B" {
				// LanId не A/B — PRP_WRONG_LAN на каждый кадр [PLAN, уточнения п. 19].
				wantCodes(t, res, append(tt.codes, CodePRPWrongLAN)...)
				return
			}
			wantCodes(t, res, tt.codes...)
		})
	}
}

func TestSources(t *testing.T) {
	prp := svtest.Generate(svtest.StreamLE("AMU1", 200))
	eth0, eth1, prp0 := svtest.SplitPRP(prp)
	other := svtest.StreamLE("AMU1", 200)
	other.PRP = &svtest.PRPConfig{Lans: []uint8{0xC}}

	// При обеих LAN у ключа есть и объединённый поток A+B: в нём 199
	// кадров — первый отсчёт пришёл до появления второй LAN.
	comb := Source{CombinedFile, LANAB}
	tests := []struct {
		name  string
		files [][]svtest.Packet
		want  []Source
		both  bool // у ключа есть обе LAN
	}{
		{
			"eth0 и eth1 — два файла",
			[][]svtest.Packet{eth0, eth1},
			[]Source{comb, {0, LANA}, {1, LANB}},
			true,
		},
		{
			"LAN A и B в одном файле",
			[][]svtest.Packet{prp},
			[]Source{comb, {0, LANA}, {0, LANB}},
			true,
		},
		{"только eth0", [][]svtest.Packet{eth0}, []Source{{0, LANA}}, false},
		{"prp0 без RCT", [][]svtest.Packet{prp0}, []Source{{0, LANNone}}, false},
		{
			"eth0, eth1, prp0",
			[][]svtest.Packet{eth0, eth1, prp0},
			[]Source{comb, {0, LANA}, {1, LANB}, {2, LANNone}},
			true,
		},
		{
			"LanId не A/B",
			[][]svtest.Packet{svtest.Generate(other)},
			[]Source{{0, LANOther}},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEngine(DefaultConfig(), defaultNames(len(tt.files)))
			feedFiles(t, e, tt.files...)
			res := e.Finish()
			got := make([]Source, 0, len(res.Streams))
			for i := range res.Streams {
				m := &res.Streams[i]
				got = append(got, m.Source)
				want := uint64(200)
				if m.Source == comb {
					want = 199
				}
				if m.Frames != want {
					t.Errorf("%+v: кадров %d, ожидается %d", m.Source, m.Frames, want)
				}
			}
			slices.SortFunc(got, func(a, b Source) int {
				if a.File != b.File {
					return a.File - b.File
				}
				return int(a.LAN) - int(b.LAN)
			})
			if !slices.Equal(got, tt.want) {
				t.Errorf("источники %v, ожидаются %v", got, tt.want)
			}
			if len(e.keys) != 1 {
				t.Fatalf("ключей %d, ожидается 1", len(e.keys))
			}
			for _, ks := range e.keys {
				if ks.bothLANs() != tt.both {
					t.Errorf("bothLANs = %v, ожидается %v", ks.bothLANs(), tt.both)
				}
			}
			if tt.name == "LanId не A/B" {
				// LanId не A/B — PRP_WRONG_LAN на каждый кадр [PLAN, уточнения п. 19].
				wantCodes(t, res, CodePRPWrongLAN)
				return
			}
			wantCodes(t, res)
		})
	}
}

func TestInternSvID(t *testing.T) {
	prp := svtest.Generate(svtest.StreamLE("AMU1", 50))
	eth0, eth1, prp0 := svtest.SplitPRP(prp)
	res := run(t, DefaultConfig(), eth0, eth1, prp0)
	// eth0, eth1, prp0 и объединённый A+B.
	if len(res.Streams) != 4 {
		t.Fatalf("потоков %d, ожидается 4", len(res.Streams))
	}
	p := unsafe.StringData(res.Streams[0].Key.SvID)
	for i := range res.Streams {
		if q := unsafe.StringData(res.Streams[i].Key.SvID); q != p {
			t.Errorf("поток %d: svID не интернирован", i)
		}
	}
}

// nonSV — кадр ARP (не SV) с меткой ts.
func nonSV(ts int64) svtest.Packet {
	data := make([]byte, 42)
	copy(data, []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	data[12], data[13] = 0x08, 0x06
	return svtest.Packet{TS: ts, Data: data}
}

func TestFileAccounting(t *testing.T) {
	c := leStream("AMU1", macA, 100)
	pkts := svtest.Generate(c, svtest.Defect{Kind: svtest.DefectTimeBack, At: 50, Dur: 300 * time.Microsecond})
	first := pkts[0].TS - 1000
	pkts = append([]svtest.Packet{nonSV(first)}, pkts...)
	pkts = append(pkts, nonSV(pkts[len(pkts)-1].TS+1))

	res := run(t, DefaultConfig(), pkts)
	fi := res.Files[0]
	if fi.Name != "file0.pcap" || fi.Frames != 102 || fi.SVFrames != 100 {
		t.Errorf("файл %+v: ожидается 102 кадра, 100 SV", fi)
	}
	if fi.FirstTS != first || fi.LastTS != pkts[len(pkts)-1].TS {
		t.Errorf("метки файла %d–%d, ожидается %d–%d", fi.FirstTS, fi.LastTS, first, pkts[len(pkts)-1].TS)
	}
	if fi.Backwards != 1 {
		t.Errorf("меток назад %d, ожидается 1", fi.Backwards)
	}
	m := mustStream(t, res, "AMU1", Source{0, LANNone})
	if m.Frames != 100 || m.FirstTS != pkts[1].TS {
		t.Errorf("поток: кадров %d, первая метка %d", m.Frames, m.FirstTS)
	}
}

func TestWatermark(t *testing.T) {
	cfg := DefaultConfig()
	// AMU1 переносит smpCnt через 10 кадров, AMU2 — через 110: между ними
	// водяной знак держит первая метка AMU2.
	a := leStream("AMU1", macA, 2000)
	a.StartSmpCnt = 3990
	b := leStream("AMU2", macB, 2000)
	b.StartSmpCnt = 3990 - 100
	pa, pb := svtest.Generate(a), svtest.Generate(b)
	src := pcapSource(t, svtest.Mix(pa, pb))
	e := newTestEngine(cfg, defaultNames(1))

	var (
		sawHold, sawFree bool
		prevWM           int64
	)
	check := func() {
		fs := e.files[0]
		wm := e.watermark(fs)
		if wm < prevWM {
			t.Fatalf("водяной знак убывает: %d после %d", wm, prevWM)
		}
		prevWM = wm
		if fs.warming > 0 {
			if wm > fs.warmMin {
				t.Fatalf("водяной знак %d больше первой метки прогрева %d", wm, fs.warmMin)
			}
			if wm < fs.lastTS {
				sawHold = true
			}
			return
		}
		if wm != fs.lastTS {
			t.Fatalf("без прогрева водяной знак %d ≠ метке файла %d", wm, fs.lastTS)
		}
		sawFree = true
	}
	feedOneByOne(t, e, src, check)
	if !sawHold || !sawFree {
		t.Errorf("водяной знак: удержание %v, освобождение %v", sawHold, sawFree)
	}
}
