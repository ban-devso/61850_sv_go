package analysis

import (
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// BenchmarkPRPCombine — Engine.Feed пары LAN A и B одного потока 4000/1
// в одном файле после прогрева всех трёх потоков (A, B, объединённый):
// одна операция — копия A и копия B отсчёта. Требование: 0 аллокаций.
func BenchmarkPRPCombine(b *testing.B) {
	const perSec = 4000
	pkts := svtest.Generate(svtest.StreamLE("AMU1", perSec)) // A0 B0 A1 B1…
	dfs := make([]decode.Frame, len(pkts))
	for i := range pkts {
		if err := dfs[i].Decode(pkts[i].Data); err != nil {
			b.Fatal(err)
		}
	}
	e := NewEngine(DefaultConfig(), []FileInfo{{Name: "prp"}})
	var cf capture.Frame
	base := pkts[0].TS
	feed := func(i int) {
		for lan := range 2 {
			df := &dfs[(i%perSec)*2+lan]
			df.PRP.SeqNr = uint16(i)             //nolint:gosec // SeqNr по модулю 2¹⁶
			cf.Num = uint64(2*i+lan) + 1         //nolint:gosec // i ≥ 0
			cf.TS = base + int64(i)*250_000 + 30 // копия B на 30 нс позже
			e.Feed(&cf, df)
		}
	}
	n := 0
	for ; n < 3*perSec; n++ {
		feed(n)
	}
	for _, s := range e.order {
		if s.warming {
			b.Fatalf("поток %+v не вышел из прогрева", s.src)
		}
	}
	if len(e.order) != 3 {
		b.Fatalf("потоков %d, ожидается 3", len(e.order))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		feed(n)
		n++
	}
}
