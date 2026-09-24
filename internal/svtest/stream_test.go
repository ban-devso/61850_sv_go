package svtest_test

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// sampleTS — t(k) из doc-комментария StreamConfig при нулевом джиттере.
func sampleTS(cfg svtest.StreamConfig, k int) int64 {
	return svtest.Epoch + int64(cfg.StartSmpCnt+k)*1e9/int64(cfg.Rate) +
		cfg.Delay.Nanoseconds()
}

func baseCfg(frames int) svtest.StreamConfig {
	return svtest.StreamConfig{
		SvID:     "MU01",
		APPID:    0x4000,
		VLANs:    []svtest.VLAN{{Priority: 4}},
		Rate:     4000,
		NoASDU:   1,
		Channels: 8,
		SmpSynch: 1,
		ConfRev:  1,
		Frames:   frames,
	}
}

// frameView — кадр потока, разобранный тестовым разборщиком.
type frameView struct {
	svtest.Packet
	parsed
}

func view(t *testing.T, pkts []svtest.Packet) []frameView {
	t.Helper()
	out := make([]frameView, len(pkts))
	for i, p := range pkts {
		out[i] = frameView{p, parseFrame(t, p.Data)}
	}
	return out
}

func smpCnts(fv []frameView) []int {
	var out []int
	for _, f := range fv {
		for _, a := range f.asdus {
			out = append(out, int(a.smpCnt))
		}
	}
	return out
}

func indexes(pkts []svtest.Packet) []int {
	out := make([]int, len(pkts))
	for i, p := range pkts {
		out[i] = p.Index
	}
	return out
}

func seqRange(from, n int) []int {
	out := make([]int, n)
	for i := range n {
		out[i] = from + i
	}
	return out
}

func TestGenerateClean(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		rate   int
		noASDU int
		start  int
		delay  time.Duration
	}{
		{"9-2LE 4000/с", 4000, 1, 0, 0},
		{"61869-9 4800/с noASDU 2", 4800, 2, 0, 150 * time.Microsecond},
		{"перенос smpCnt", 4000, 1, 3995, 0},
		{"1000/с, фаза 3,2 мс", 1000, 1, 17, 3200 * time.Microsecond},
		{"noASDU 8", 12800, 8, 12790, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseCfg(20)
			cfg.Rate, cfg.NoASDU, cfg.StartSmpCnt, cfg.Delay = tt.rate, tt.noASDU, tt.start, tt.delay
			fv := view(t, svtest.Generate(cfg))
			if len(fv) != 20 {
				t.Fatalf("кадров %d, want 20", len(fv))
			}
			for i, f := range fv {
				if f.Index != i || f.Lan != 0 || f.rct {
					t.Fatalf("кадр %d: Index %d, Lan %d, RCT %v", i, f.Index, f.Lan, f.rct)
				}
				last := i*tt.noASDU + tt.noASDU - 1
				if want := sampleTS(cfg, last); f.TS != want {
					t.Fatalf("кадр %d: TS %d, want %d", i, f.TS, want)
				}
				if len(f.asdus) != tt.noASDU {
					t.Fatalf("кадр %d: ASDU %d", i, len(f.asdus))
				}
				for j, a := range f.asdus {
					want := (tt.start + i*tt.noASDU + j) % tt.rate
					if int(a.smpCnt) != want || a.svID != "MU01" ||
						a.smpSynch != 1 || a.confRev != 1 {
						t.Fatalf("кадр %d ASDU %d: %+v, smpCnt want %d", i, j, a, want)
					}
				}
				if f.nVLAN != 1 {
					t.Fatalf("VLAN %d", f.nVLAN)
				}
			}
		})
	}
}

func TestGenerateDefaults(t *testing.T) {
	t.Parallel()

	// Нулевые Rate, NoASDU, Channels, Dst, Src, Epoch — значения 9-2LE.
	pkts := svtest.Generate(svtest.StreamConfig{SvID: "X", Frames: 3})
	if len(pkts) != 3 {
		t.Fatalf("кадров %d", len(pkts))
	}
	b := pkts[1].Data
	if !bytes.Equal(b[:6], svtest.DstMAC[:]) || !bytes.Equal(b[6:12], svtest.SrcMAC[:]) {
		t.Errorf("MAC по умолчанию: %X", b[:12])
	}
	if !bytes.Contains(b, append([]byte{0x87, 0x40}, svtest.SeqData(8)...)) {
		t.Errorf("нет 8 каналов по умолчанию")
	}
	if got, want := pkts[1].TS-pkts[0].TS, int64(250_000); got != want {
		t.Errorf("интервал %d, want %d", got, want)
	}
	if pkts[0].TS != svtest.Epoch {
		t.Errorf("TS[0] %d, want Epoch", pkts[0].TS)
	}
}

func TestGenerateTemplate(t *testing.T) {
	t.Parallel()

	smpRate := uint16(4000)
	tmpl := svtest.NewFrame("ignored", 0)
	tmpl.Simulate = true
	tmpl.FCS = true
	tmpl.Padding = 2
	tmpl.HSR = &svtest.HSR{SeqNr: 100, LSDUSize: -1}
	tmpl.ASDUs[0].SmpRate = &smpRate
	cfg := baseCfg(3)
	cfg.Template = &tmpl
	pkts := svtest.Generate(cfg)
	for i, p := range pkts {
		f := parseFrame(t, p.Data)
		if !f.simBit || !f.fcs || f.asdus[0].svID != "MU01" {
			t.Fatalf("кадр %d: шаблон не применён: %+v", i, f)
		}
		if !bytes.Contains(p.Data, []byte{0x86, 0x02, 0x0F, 0xA0}) {
			t.Fatalf("кадр %d: нет smpRate из шаблона", i)
		}
		if got := binary.BigEndian.Uint16(p.Data[20:]); got != uint16(100+i) {
			t.Fatalf("кадр %d: HSR SeqNr %d", i, got)
		}
	}

	// Нулевые Length и NoASDU шаблона означают верные значения.
	cfg.Template = &svtest.Frame{FCS: true}
	f := parseFrame(t, svtest.Generate(cfg)[0].Data)
	if !f.fcs || len(f.asdus) != 1 {
		t.Fatalf("шаблон без Length: %+v", f)
	}
}

func TestGeneratePRP(t *testing.T) {
	t.Parallel()

	cfg := baseCfg(5)
	cfg.PRP = &svtest.PRPConfig{
		Lans:     []uint8{svtest.LanA, svtest.LanB},
		SeqStart: 65534,
		LanSkew:  3 * time.Microsecond,
	}
	fv := view(t, svtest.Generate(cfg))
	if len(fv) != 10 {
		t.Fatalf("кадров %d, want 10", len(fv))
	}
	for i := range 5 {
		a, b := fv[2*i], fv[2*i+1]
		wantSeq := uint16(65534 + i)
		if a.Lan != svtest.LanA || b.Lan != svtest.LanB {
			t.Fatalf("кадр %d: LAN %X %X", i, a.Lan, b.Lan)
		}
		if a.Seq != wantSeq || b.Seq != wantSeq || a.seq != wantSeq || b.seq != wantSeq {
			t.Fatalf("кадр %d: SeqNr %d/%d %d/%d, want %d", i, a.Seq, a.seq, b.Seq, b.seq, wantSeq)
		}
		if a.lan != svtest.LanA || b.lan != svtest.LanB {
			t.Fatalf("кадр %d: LanId в RCT %X %X", i, a.lan, b.lan)
		}
		if b.TS-a.TS != 3000 {
			t.Fatalf("кадр %d: сдвиг B %d", i, b.TS-a.TS)
		}
		if want := len(a.Data) - 14 - 4; a.lsdu != want {
			t.Fatalf("LSDUsize %d, want %d", a.lsdu, want)
		}
		if a.Index != i || b.Index != i {
			t.Fatalf("Index %d %d", a.Index, b.Index)
		}
	}
}

func TestGenerateJitter(t *testing.T) {
	t.Parallel()

	cfg := baseCfg(2000)
	cfg.Jitter = 100 * time.Microsecond
	cfg.Seed = 42
	a := svtest.Generate(cfg)
	b := svtest.Generate(cfg)
	if !slices.EqualFunc(a, b, func(x, y svtest.Packet) bool { return x.TS == y.TS }) {
		t.Fatalf("один seed — разные метки")
	}
	cfg.Seed = 43
	if c := svtest.Generate(cfg); c[10].TS == a[10].TS && c[11].TS == a[11].TS {
		t.Fatalf("другой seed — те же метки")
	}
	moved := 0
	for i, p := range a {
		nom := sampleTS(cfg, i)
		if p.TS < nom-cfg.Jitter.Nanoseconds() || p.TS > nom+cfg.Jitter.Nanoseconds() {
			t.Fatalf("кадр %d: отклонение %d вне ±Jitter", i, p.TS-nom)
		}
		if p.TS != nom {
			moved++
		}
		if i > 0 && p.TS < a[i-1].TS {
			t.Fatalf("кадр %d: метка убывает", i)
		}
	}
	if moved < len(a)/2 {
		t.Fatalf("джиттер почти не сдвинул метки: %d", moved)
	}
}

func TestGenerateDefects(t *testing.T) {
	t.Parallel()

	const period = 250_000 // нс при 4000/с
	type check func(t *testing.T, cfg svtest.StreamConfig, fv []frameView)

	tests := []struct {
		name    string
		prp     bool
		start   int
		defects []svtest.Defect
		check   check
	}{
		{
			name:    "потеря 2 кадров",
			prp:     true,
			defects: []svtest.Defect{{Kind: svtest.DefectLoss, At: 3, N: 2}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				a := filter(fv, svtest.LanA)
				if got, want := indexesV(a), []int{0, 1, 2, 5, 6, 7, 8, 9}; !slices.Equal(got, want) {
					t.Fatalf("Index %v, want %v", got, want)
				}
				// SeqNr израсходован: после 2 идёт 5.
				if a[3].seq != 5 || len(filter(fv, svtest.LanB)) != 8 {
					t.Fatalf("SeqNr %d, кадров B %d", a[3].seq, len(filter(fv, svtest.LanB)))
				}
			},
		},
		{
			name:    "провал LAN B",
			prp:     true,
			defects: []svtest.Defect{{Kind: svtest.DefectLoss, At: 2, N: 5, Lan: svtest.LanB}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				if got := len(filter(fv, svtest.LanA)); got != 10 {
					t.Fatalf("кадров A %d", got)
				}
				if got, want := indexesV(filter(fv, svtest.LanB)), []int{0, 1, 7, 8, 9}; !slices.Equal(got, want) {
					t.Fatalf("Index B %v, want %v", got, want)
				}
			},
		},
		{
			// Как на реальных дампах [05, 11.3]: smpCnt 3998 → 3999 через
			// 1000,25 мс, SeqNr +1.
			name:    "пауза публикации 1 с",
			prp:     true,
			start:   3994,
			defects: []svtest.Defect{{Kind: svtest.DefectPause, At: 5, Dur: time.Second}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				a := filter(fv, svtest.LanA)
				if len(a) != 10 {
					t.Fatalf("кадров %d, want 10", len(a))
				}
				if got := a[5].TS - a[4].TS; got != int64(1e9+period) {
					t.Fatalf("dt %d, want %d", got, int64(1e9+period))
				}
				if a[4].asdus[0].smpCnt != 3998 || a[5].asdus[0].smpCnt != 3999 {
					t.Fatalf("smpCnt %d → %d", a[4].asdus[0].smpCnt, a[5].asdus[0].smpCnt)
				}
				if a[5].seq-a[4].seq != 1 || a[5].Index != 5 {
					t.Fatalf("SeqNr +%d, Index %d", a[5].seq-a[4].seq, a[5].Index)
				}
				if got := a[6].TS - a[5].TS; got != period {
					t.Fatalf("после паузы dt %d", got)
				}
			},
		},
		{
			name:    "пауза 1000,5 мс",
			start:   3994,
			defects: []svtest.Defect{{Kind: svtest.DefectPause, At: 5, Dur: 1000500 * time.Microsecond}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				// 4002 кадра не опубликованы: smpCnt 3998 → 1.
				if got := fv[5].TS - fv[4].TS; got != 4003*period {
					t.Fatalf("dt %d", got)
				}
				if fv[5].asdus[0].smpCnt != 1 {
					t.Fatalf("smpCnt после паузы %d", fv[5].asdus[0].smpCnt)
				}
			},
		},
		{
			name:    "дубль",
			prp:     true,
			defects: []svtest.Defect{{Kind: svtest.DefectDuplicate, At: 4, Lan: svtest.LanA}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				a := filter(fv, svtest.LanA)
				if len(a) != 11 || len(filter(fv, svtest.LanB)) != 10 {
					t.Fatalf("кадров A %d", len(a))
				}
				if !a[5].Dup || a[4].Dup || a[5].Index != 4 || a[5].seq != a[4].seq ||
					!bytes.Equal(a[5].Data, a[4].Data) {
					t.Fatalf("дубль: %+v", a[5].Packet)
				}
				if got := a[5].TS - a[4].TS; got != 27_000 {
					t.Fatalf("дубль через %d нс, want 27 мкс", got)
				}
			},
		},
		{
			name:    "дубль через 300 мкс",
			defects: []svtest.Defect{{Kind: svtest.DefectDuplicate, At: 4, Dur: 300 * time.Microsecond}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				// Дубль позже следующего кадра: результат отсортирован по времени.
				if got, want := indexesV(fv), []int{0, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9}; !slices.Equal(got, want) {
					t.Fatalf("Index %v, want %v", got, want)
				}
				if !fv[6].Dup || fv[6].TS-fv[4].TS != 300_000 {
					t.Fatalf("дубль %+v", fv[6].Packet)
				}
			},
		},
		{
			name:    "перестановка",
			defects: []svtest.Defect{{Kind: svtest.DefectReorder, At: 2}},
			check: func(t *testing.T, cfg svtest.StreamConfig, fv []frameView) {
				if got, want := smpCnts(fv)[:5], []int{0, 1, 3, 2, 4}; !slices.Equal(got, want) {
					t.Fatalf("smpCnt %v, want %v", got, want)
				}
				if fv[2].Index != 3 || fv[3].Index != 2 {
					t.Fatalf("Index %d %d", fv[2].Index, fv[3].Index)
				}
				for i, f := range fv {
					if f.TS != sampleTS(cfg, i) {
						t.Fatalf("кадр %d: метка сдвинута", i)
					}
				}
			},
		},
		{
			name:    "smpCnt назад на 3",
			defects: []svtest.Defect{{Kind: svtest.DefectSmpCntBack, At: 5, N: 3}},
			check: func(t *testing.T, cfg svtest.StreamConfig, fv []frameView) {
				if got, want := smpCnts(fv), []int{0, 1, 2, 3, 4, 2, 3, 4, 5, 6}; !slices.Equal(got, want) {
					t.Fatalf("smpCnt %v, want %v", got, want)
				}
				if fv[5].TS != sampleTS(cfg, 5) {
					t.Fatalf("метка сдвинута")
				}
			},
		},
		{
			name:    "перезапуск MU",
			start:   1000,
			defects: []svtest.Defect{{Kind: svtest.DefectSmpCntBack, At: 5, Value: 0}},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				if got, want := smpCnts(fv), []int{1000, 1001, 1002, 1003, 1004, 0, 1, 2, 3, 4}; !slices.Equal(got, want) {
					t.Fatalf("smpCnt %v, want %v", got, want)
				}
			},
		},
		{
			name: "smpSynch и confRev",
			defects: []svtest.Defect{
				{Kind: svtest.DefectSmpSynch, At: 3, Value: 0},
				{Kind: svtest.DefectConfRev, At: 6, Value: 2},
				{Kind: svtest.DefectSmpSynch, At: 8, Value: 2},
			},
			check: func(t *testing.T, _ svtest.StreamConfig, fv []frameView) {
				wantSynch := []uint8{1, 1, 1, 0, 0, 0, 0, 0, 2, 2}
				wantRev := []uint32{1, 1, 1, 1, 1, 1, 2, 2, 2, 2}
				for i, f := range fv {
					if a := f.asdus[0]; a.smpSynch != wantSynch[i] || a.confRev != wantRev[i] {
						t.Fatalf("кадр %d: smpSynch %d confRev %d", i, a.smpSynch, a.confRev)
					}
				}
			},
		},
		{
			name:    "метка назад",
			prp:     true,
			defects: []svtest.Defect{{Kind: svtest.DefectTimeBack, At: 3, Dur: time.Millisecond, Lan: svtest.LanB}},
			check: func(t *testing.T, cfg svtest.StreamConfig, fv []frameView) {
				// Положение кадра в срезе не меняется, меняется только метка.
				if got := indexesV(fv); !slices.Equal(got, []int{0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9}) {
					t.Fatalf("Index %v", got)
				}
				if fv[7].Lan != svtest.LanB || fv[7].TS != sampleTS(cfg, 3)-1e6 {
					t.Fatalf("метка B %d", fv[7].TS-sampleTS(cfg, 3))
				}
				if fv[6].TS != sampleTS(cfg, 3) {
					t.Fatalf("метка A изменена")
				}
			},
		},
		{
			name:    "сдвиг фазы",
			defects: []svtest.Defect{{Kind: svtest.DefectPhaseShift, At: 4, Dur: 500 * time.Microsecond}},
			check: func(t *testing.T, cfg svtest.StreamConfig, fv []frameView) {
				for i, f := range fv {
					want := sampleTS(cfg, i)
					if i >= 4 {
						want += 500_000
					}
					if f.TS != want {
						t.Fatalf("кадр %d: TS %d, want %d", i, f.TS, want)
					}
				}
				if got := smpCnts(fv); !slices.Equal(got, seqRange(0, 10)) {
					t.Fatalf("smpCnt %v", got)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := baseCfg(10)
			cfg.StartSmpCnt = tt.start
			if tt.prp {
				cfg.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA, svtest.LanB}}
			}
			pkts := svtest.Generate(cfg, tt.defects...)
			tt.check(t, cfg, view(t, pkts))
		})
	}
}

func filter(fv []frameView, lan uint8) []frameView {
	var out []frameView
	for _, f := range fv {
		if f.Lan == lan {
			out = append(out, f)
		}
	}
	return out
}

func indexesV(fv []frameView) []int {
	out := make([]int, len(fv))
	for i, f := range fv {
		out[i] = f.Index
	}
	return out
}

func TestMix(t *testing.T) {
	t.Parallel()

	a := baseCfg(4)
	b := baseCfg(4)
	b.SvID = "MU02"
	b.Delay = 100 * time.Microsecond
	c := baseCfg(2)
	c.SvID = "MU03"
	sa, sb, sc := svtest.Generate(a), svtest.Generate(b), svtest.Generate(c)
	m := svtest.Mix(sa, sb, sc)
	if len(m) != 10 {
		t.Fatalf("кадров %d", len(m))
	}
	wantStream := []int{0, 2, 1, 0, 2, 1, 0, 1, 0, 1}
	for i, p := range m {
		if p.Stream != wantStream[i] {
			t.Fatalf("кадр %d: Stream %d, want %d", i, p.Stream, wantStream[i])
		}
		if i > 0 && p.TS < m[i-1].TS {
			t.Fatalf("кадр %d: не отсортировано", i)
		}
	}
	if sa[0].Stream != 0 || sc[0].Stream != 0 {
		t.Fatalf("Mix изменил исходные срезы")
	}
}

func TestMixKeepsTimeBack(t *testing.T) {
	t.Parallel()

	a := baseCfg(6)
	b := baseCfg(6)
	b.SvID = "MU02"
	b.Delay = 10 * time.Microsecond
	sa := svtest.Generate(a, svtest.Defect{Kind: svtest.DefectTimeBack, At: 3, Dur: time.Millisecond})
	m := svtest.Mix(sa, svtest.Generate(b))
	// Кадр с меткой назад остаётся после своих предшественников в потоке.
	var got []int
	for _, p := range m {
		if p.Stream == 0 {
			got = append(got, p.Index)
		}
	}
	if !slices.Equal(got, seqRange(0, 6)) {
		t.Fatalf("порядок потока 0: %v", got)
	}
}

func TestDropWindow(t *testing.T) {
	t.Parallel()

	a := svtest.Generate(baseCfg(10))
	b := baseCfg(10)
	b.SvID = "MU02"
	b.Delay = 100 * time.Microsecond
	m := svtest.Mix(a, svtest.Generate(b))
	// Окно [t(2), t(5)) — кадры 2, 3, 4 обоих потоков.
	from := a[2].TS
	got := svtest.DropWindow(m, from, time.Duration(a[5].TS-from))
	if len(got) != 14 {
		t.Fatalf("кадров %d, want 14", len(got))
	}
	for _, p := range got {
		if p.TS >= from && p.TS < a[5].TS {
			t.Fatalf("кадр в окне: %+v", p)
		}
	}
	if len(m) != 20 {
		t.Fatalf("исходный срез изменён")
	}
}

func prpStream(t *testing.T, fcs bool, defects ...svtest.Defect) []svtest.Packet {
	t.Helper()
	cfg := baseCfg(6)
	cfg.PRP = &svtest.PRPConfig{
		Lans:    []uint8{svtest.LanA, svtest.LanB},
		LanSkew: 5 * time.Microsecond,
	}
	if fcs {
		tmpl := svtest.NewFrame("", 0)
		tmpl.FCS = true
		tmpl.Padding = 3
		cfg.Template = &tmpl
	}
	return svtest.Generate(cfg, defects...)
}

func TestFilterLan(t *testing.T) {
	t.Parallel()

	pkts := prpStream(t, false)
	for _, lan := range []uint8{svtest.LanA, svtest.LanB} {
		got := svtest.FilterLan(pkts, lan)
		if len(got) != 6 {
			t.Fatalf("LAN %X: кадров %d", lan, len(got))
		}
		for _, p := range got {
			if p.Lan != lan || parseFrame(t, p.Data).lan != lan {
				t.Fatalf("LAN %X: чужой кадр %+v", lan, p)
			}
		}
	}
}

func TestToLRE(t *testing.T) {
	t.Parallel()

	for _, fcs := range []bool{false, true} {
		pkts := prpStream(t, fcs,
			svtest.Defect{Kind: svtest.DefectLoss, At: 1, Lan: svtest.LanA, N: 1},
			svtest.Defect{Kind: svtest.DefectDuplicate, At: 3, Lan: svtest.LanA})
		lre := svtest.ToLRE(pkts)
		// Утечка дубля prp0 [05, 11.2]: внедрённый дубль остаётся.
		if got, want := indexes(lre), []int{0, 1, 2, 3, 3, 4, 5}; !slices.Equal(got, want) {
			t.Fatalf("FCS %v: Index %v, want %v", fcs, got, want)
		}
		wantLan := []uint8{svtest.LanA, svtest.LanB, svtest.LanA, svtest.LanA, svtest.LanA, svtest.LanA, svtest.LanA}
		for i, p := range lre {
			f := parseFrame(t, p.Data)
			if f.rct || p.Lan != 0 || p.Seq != 0 {
				t.Fatalf("FCS %v кадр %d: RCT не снят", fcs, i)
			}
			if f.fcs != fcs {
				t.Fatalf("FCS %v кадр %d: FCS %v", fcs, i, f.fcs)
			}
			// Копия — первая по времени: A, а для потерянного в A кадра 1 — B.
			var src svtest.Packet
			for _, q := range pkts {
				if q.Index == p.Index && q.Dup == p.Dup && q.Lan == wantLan[i] {
					src = q
					break
				}
			}
			if p.TS != src.TS || len(p.Data) != len(src.Data)-6 {
				t.Fatalf("FCS %v кадр %d: TS %d/%d, длина %d/%d", fcs, i,
					p.TS, src.TS, len(p.Data), len(src.Data))
			}
			n := len(p.Data)
			if fcs {
				n -= 4
				if crc32.ChecksumIEEE(p.Data[:n]) != binary.LittleEndian.Uint32(p.Data[n:]) {
					t.Fatalf("FCS не пересчитан")
				}
			}
			if !bytes.Equal(p.Data[:n], src.Data[:n]) {
				t.Fatalf("FCS %v кадр %d: содержимое изменено", fcs, i)
			}
		}
	}
}

func TestStreamLEAndSplitPRP(t *testing.T) {
	t.Parallel()

	cfg := svtest.StreamLE("AMU1", 8)
	if cfg.Rate != 4000 || cfg.NoASDU != 1 || cfg.Channels != 8 || cfg.SmpSynch != 1 ||
		cfg.ConfRev != 1 || cfg.APPID != 0x4000 || len(cfg.VLANs) != 1 || cfg.PRP == nil ||
		cfg.Src != svtest.SrcMAC || cfg.Dst != svtest.DstMAC {
		t.Fatalf("StreamLE: %+v", cfg)
	}
	eth0, eth1, prp0 := svtest.SplitPRP(svtest.Generate(cfg))
	if len(eth0) != 8 || len(eth1) != 8 || len(prp0) != 8 {
		t.Fatalf("кадров %d %d %d", len(eth0), len(eth1), len(prp0))
	}
	if eth0[0].Lan != svtest.LanA || eth1[0].Lan != svtest.LanB || prp0[0].Lan != 0 {
		t.Fatalf("LAN %X %X %X", eth0[0].Lan, eth1[0].Lan, prp0[0].Lan)
	}
}
