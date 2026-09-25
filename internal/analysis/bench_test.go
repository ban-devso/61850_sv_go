package analysis

import (
	"bytes"
	"context"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// BenchmarkEngineFeed — Engine.Feed на потоке 4000/1 (LAN A) после
// прогрева: одна секунда кадров разобрана заранее и подаётся по кругу
// с растущими меткой и SeqNr. Требование: 0 аллокаций на кадр.
func BenchmarkEngineFeed(b *testing.B) {
	benchmarkEngineFeed(b, Options{})
}

// benchmarkEngineFeed — BenchmarkEngineFeed с возможностями движка opts.
func benchmarkEngineFeed(b *testing.B, opts Options) {
	b.Helper()
	const perSec = 4000
	pkts := svtest.Generate(ethStream("AMU1", macA, perSec))
	dfs := make([]decode.Frame, len(pkts))
	for i := range pkts {
		if err := dfs[i].Decode(pkts[i].Data); err != nil {
			b.Fatal(err)
		}
	}
	e := NewEngineWith(DefaultConfig(), opts, []FileInfo{{Name: "eth0"}})
	var cf capture.Frame
	base := pkts[0].TS
	feed := func(i int) {
		df := &dfs[i%perSec]
		df.PRP.SeqNr = uint16(i) //nolint:gosec // SeqNr по модулю 2¹⁶
		cf.Num = uint64(i) + 1   //nolint:gosec // i ≥ 0
		cf.TS = base + int64(i)*250_000
		cf.Offset = 24 + int64(i)*int64(len(pkts[0].Data)+16)
		e.Feed(&cf, df)
	}
	n := 0
	for ; n < 2*perSec; n++ {
		feed(n)
	}
	if e.order[0].warming {
		b.Fatal("поток не вышел из прогрева")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		feed(n)
		n++
	}
}

// BenchmarkPipeline — конвейер capture → decode → Engine → Finish на
// синтетическом pcap в памяти: 10 потоков 4000/1 LAN A по 2 с (80 000
// кадров). Метрика frames/s — требование этапа 2: ≥ 1 млн кадров/с.
func BenchmarkPipeline(b *testing.B) {
	streams := make([][]svtest.Packet, 10)
	for i := range streams {
		c := ethStream("AMU"+string(rune('0'+i)), svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, byte(i)}, 8000)
		c.StartSmpCnt = 397 * i
		streams[i] = svtest.Generate(c)
	}
	pkts := svtest.Mix(streams...)
	var buf bytes.Buffer
	if err := svtest.WritePcap(&buf, pkts, svtest.PcapOptions{}); err != nil {
		b.Fatal(err)
	}
	data := buf.Bytes()
	files := []FileInfo{{Name: "eth0"}}

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for range b.N {
		r, err := capture.NewReader(bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		res, err := Run(context.Background(), DefaultConfig(), files, r)
		if err != nil {
			b.Fatal(err)
		}
		if len(res.Streams) != len(streams) {
			b.Fatalf("потоков %d", len(res.Streams))
		}
	}
	b.ReportMetric(float64(len(pkts))*float64(b.N)/b.Elapsed().Seconds(), "frames/s")
}
