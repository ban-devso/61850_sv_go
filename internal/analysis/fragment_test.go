package analysis

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// TestFragment: фрагмент — кадры обоих файлов на интервале по времени,
// читается capture и pcapgo; фильтр потока, объединённый поток A+B.
func TestFragment(t *testing.T) {
	t.Parallel()
	c1 := svtest.StreamLE("MU1", 4000)
	c2 := svtest.StreamLE("MU2", 4000)
	c2.Src = svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xB9}
	c2.Delay = 30_000
	a, b, _ := svtest.SplitPRP(svtest.Mix(svtest.Generate(c1), svtest.Generate(c2)))
	fx := runSeries(t, a, b)
	from, to := sampleAt(1000), sampleAt(1999)+50_000
	count := func(svID string, pkts ...[]svtest.Packet) int {
		n := 0
		var df decode.Frame
		for _, ps := range pkts {
			for _, p := range ps {
				if p.TS < from || p.TS > to {
					continue
				}
				if err := df.Decode(p.Data); err != nil {
					t.Fatal(err)
				}
				if svID == "" || string(df.ASDUs[0].SvID) == svID {
					n++
				}
			}
		}
		return n
	}
	comb := -1
	for i := range fx.res.Streams {
		if fx.res.Streams[i].Key.SvID == "MU1" && fx.res.Streams[i].Source.File == CombinedFile {
			comb = i
		}
	}
	for _, tt := range []struct {
		name   string
		stream int
		want   int
	}{
		{"все кадры", -1, count("", a, b)},
		{"поток MU1 LAN A", fx.stream(t, "MU1", LANA), count("MU1", a)},
		{"объединённый MU1", comb, count("MU1", a, b)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			q := &FragmentQuery{From: from, To: to, Stream: tt.stream, Open: fx.open, FCS: capture.FCSUnknown}
			n, err := fx.res.Fragment(context.Background(), q, &buf)
			if err != nil {
				t.Fatal(err)
			}
			if n != tt.want || tt.want < 1000 {
				t.Fatalf("кадров %d, ожидается %d", n, tt.want)
			}
			r, err := capture.NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			var f capture.Frame
			got, prev := 0, int64(0)
			for {
				err := r.Next(&f)
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if f.TS < from || f.TS > to || f.TS < prev {
					t.Fatalf("кадр %d: метка %d вне интервала или назад", got, f.TS)
				}
				prev = f.TS
				got++
			}
			pr, err := pcapgo.NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			pg := 0
			for {
				if _, _, err := pr.ReadPacketData(); err != nil {
					break
				}
				pg++
			}
			if got != n || pg != n {
				t.Fatalf("прочитано %d / pcapgo %d, записано %d", got, pg, n)
			}
			if est := fx.res.FragmentBytes(from, to, tt.stream); est < int64(buf.Len())/2 || est > int64(buf.Len())*3 {
				t.Fatalf("оценка %d байт, фактически %d", est, buf.Len())
			}
		})
	}
	for _, q := range []FragmentQuery{
		{From: from, To: from + 61*secNs, Stream: -1, Open: fx.open},
		{From: to, To: from, Stream: -1, Open: fx.open},
		{From: from, To: to, Stream: -1},
		{From: from, To: to, Stream: 99, Open: fx.open},
	} {
		if err := fx.res.CheckFragment(&q); err == nil {
			t.Errorf("%+v: нет ошибки", q)
		}
	}
}

// TestPRP0Reread: при Config.PRP0 участки файла перечитываются с теми же
// настройками разбора — поток LAN A кадров PRP-0 находится в осциллограмме
// и во фрагменте.
func TestPRP0Reread(t *testing.T) {
	t.Parallel()
	c := waveStream("MU1", 2000, wavePhase)
	c.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA}, PRP0: true}
	cfg := DefaultConfig()
	cfg.PRP0 = true
	fx := runSeriesCfg(t, cfg, svtest.Generate(c))
	s := fx.stream(t, "MU1", LANA)
	from, to := sampleAt(1000), sampleAt(1099)
	w, err := fx.res.Waveform(context.Background(), WaveQuery{Stream: s, From: from, To: to, Open: fx.open})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	n, err := fx.res.Fragment(context.Background(), &FragmentQuery{From: from, To: to, Stream: s, Open: fx.open}, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if w.Samples != 100 || n != 100 {
		t.Fatalf("отсчётов %d, кадров фрагмента %d", w.Samples, n)
	}
}
