package analysis

import (
	"slices"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

func TestSmpCntZeros(t *testing.T) {
	var z SmpCntZeros
	for i := range int64(5) {
		z.Add(1000+i, 3)
	}
	if z.Count != 5 || z.First != 1000 || z.Last != 1004 ||
		!slices.Equal(z.Times, []int64{1000, 1001, 1002}) || !z.Truncated {
		t.Errorf("моменты %+v", z)
	}

	var one SmpCntZeros
	one.Add(7, SmpCntZerosMax)
	if one.Count != 1 || one.First != 7 || one.Last != 7 || one.Truncated || len(one.Times) != 1 {
		t.Errorf("один момент: %+v", one)
	}
}

// TestStreamSmpCntZeros: все моменты smpCnt = 0 потока [02, 3.5 P0] —
// метки кадров, в которых есть ASDU с smpCnt = 0 (в том числе не первый).
func TestStreamSmpCntZeros(t *testing.T) {
	le := svtest.Generate(leStream("AMU1", macA, 12000))
	// 4800/2 с smpCnt 1: ASDU кадра k — 1+2k и 2+2k, ноль — второй ASDU
	// кадров 2399 и 4799.
	two := svtest.Generate(rateStream(4800, 2, 1, 6000))
	tests := []struct {
		name string
		pkts []svtest.Packet
		want []int // индексы кадров
	}{
		{"4000/1", le, []int{0, 4000, 8000}},
		{"4800/2, ноль во втором ASDU", two, []int{2399, 4799}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts)
			z := res.Streams[0].SmpCnt0
			want := make([]int64, len(tt.want))
			for i, k := range tt.want {
				want[i] = tt.pkts[k].TS
			}
			if z.Count != uint64(len(want)) || !slices.Equal(z.Times, want) || z.Truncated ||
				z.First != want[0] || z.Last != want[len(want)-1] {
				t.Errorf("моменты %+v, ожидаются %v", z, want)
			}
		})
	}
}

// TestStreamVLANPriority: priority первого тега 802.1Q потока, −1 без тега
// [02, 3.5]; у объединённого потока A+B — как у потоков LAN.
func TestStreamVLANPriority(t *testing.T) {
	noTag := leStream("AMU2", macB, 100)
	noTag.VLANs = nil
	res := run(t, DefaultConfig(), svtest.Mix(
		svtest.Generate(leStream("AMU1", macA, 100)), svtest.Generate(noTag),
	))
	if p := mustStream(t, res, "AMU1", Source{0, LANNone}).VLANPriority; p != 6 {
		t.Errorf("AMU1: priority %d, ожидается 6", p)
	}
	if p := mustStream(t, res, "AMU2", Source{0, LANNone}).VLANPriority; p != -1 {
		t.Errorf("AMU2 без тега: priority %d, ожидается −1", p)
	}

	eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 100)))
	res = run(t, DefaultConfig(), eth0, eth1)
	for i := range res.Streams {
		if m := &res.Streams[i]; m.VLANPriority != 4 {
			t.Errorf("%+v: priority %d, ожидается 4", m.Source, m.VLANPriority)
		}
	}
}
