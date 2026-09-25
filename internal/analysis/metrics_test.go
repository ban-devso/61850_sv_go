package analysis

import (
	"slices"
	"testing"
	"time"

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
	prio6 := leStream("AMU1", macA, 100)
	prio6.VLANs = []svtest.VLAN{{Priority: 6, VID: 2}}
	noTag := leStream("AMU2", macB, 100)
	noTag.VLANs = nil
	res := run(t, DefaultConfig(), svtest.Mix(svtest.Generate(prio6), svtest.Generate(noTag)))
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

// TestStreamEdges: края потока в файле — метрики StartDelay и EndEarly
// [PLAN, уточнения п. 12]; у объединённого потока — от наиболее раннего
// начала и позднего конца файлов пары. Событий края не дают.
func TestStreamEdges(t *testing.T) {
	const period = 250 * time.Microsecond // 4000/1
	// gen — поток i с RCT в LAN lans, начало start, frames кадров.
	gen := func(i int, start time.Duration, frames int, lans ...uint8) []svtest.Packet {
		c := alignedStream(i, frames, start)
		c.PRP = &svtest.PRPConfig{Lans: lans, SeqStart: uint16(1000 * i)} //nolint:gosec // мало
		return svtest.Generate(c)
	}
	check := func(t *testing.T, m *StreamMetrics, delay, early time.Duration) {
		t.Helper()
		if m.StartDelay != delay.Nanoseconds() || m.EndEarly != early.Nanoseconds() {
			t.Errorf("%s %+v: края %d и %d нс, ожидаются %v и %v",
				m.Key.SvID, m.Source, m.StartDelay, m.EndEarly, delay, early)
		}
	}

	t.Run("один файл", func(t *testing.T) {
		// AMU1 — весь файл (3 с), AMU2 — с 0,9 с на 1 с.
		res := runNamed(t, DefaultConfig(), []string{"eth0"}, svtest.Mix(
			gen(0, 0, 12000, svtest.LanA), gen(1, 900*time.Millisecond, 4000, svtest.LanA),
		))
		wantCodes(t, res)
		check(t, mustStream(t, res, "AMU1", sEth0), 0, 0)
		check(t, mustStream(t, res, "AMU2", sEth0), 900*time.Millisecond,
			(12000-1)*period-(900*time.Millisecond+(4000-1)*period))
	})

	t.Run("пара eth0 + eth1", func(t *testing.T) {
		// AMU1 — в обеих LAN с 0,2 с на 2 с; eth0 задаёт AMU2 (0…3 с),
		// eth1 — AMU3 (0,1…3,5 с).
		pkts := svtest.Mix(
			gen(0, 200*time.Millisecond, 8000, svtest.LanA, svtest.LanB),
			gen(1, 0, 12000, svtest.LanA),
			gen(2, 100*time.Millisecond, 13600, svtest.LanB),
		)
		eth0, eth1, _ := svtest.SplitPRP(pkts)
		res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1"}, eth0, eth1)
		wantCodes(t, res)
		last1 := 200*time.Millisecond + (8000-1)*period
		end1 := 100*time.Millisecond + (13600-1)*period
		check(t, mustStream(t, res, "AMU1", sEth0), 200*time.Millisecond, (12000-1)*period-last1)
		check(t, mustStream(t, res, "AMU1", sEth1), 100*time.Millisecond, end1-last1)
		// Первый отсчёт до появления второй LAN в объединённый поток не
		// идёт: он начинается со второго кадра.
		check(t, mustStream(t, res, "AMU1", sComb), 200*time.Millisecond+period, end1-last1)
	})
}
