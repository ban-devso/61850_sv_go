package analysis

import (
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// seqGap перехода кадров (frameTransition): число кадров src MAC,
// отправленных между соседними кадрами потока, но отсутствующих в захвате.

// ethStream — поток в LAN A (файл eth0) с src MAC mac.
func ethStream(svID string, mac svtest.MAC, frames int) svtest.StreamConfig {
	c := svtest.StreamLE(svID, frames)
	c.Src = mac
	c.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA}, SeqStart: 65000}
	return c
}

// seqGaps возвращает seqGap переходов с HasSeq, отличные от 0,
// в виде {номер кадра cur: seqGap}, и число переходов с HasSeq.
func seqGaps(log spyLog, svID string) (map[uint64]int32, int) {
	gaps := map[uint64]int32{}
	n := 0
	for _, f := range log[spyKey(svID, Source{0, LANA})] {
		if !f.tr.HasSeq {
			continue
		}
		n++
		if f.tr.SeqGap != 0 {
			gaps[f.num] = f.tr.SeqGap
		}
	}
	return gaps, n
}

func TestSeqGap(t *testing.T) {
	two := func(defects ...svtest.Defect) []svtest.Packet {
		a := svtest.Generate(ethStream("AME7", macA, 400), defects...)
		b := svtest.Generate(ethStream("AME8", macA, 400), defects...)
		return renumberSeq(svtest.Mix(a, b), 65000)
	}
	// dropMixed убирает кадры смеси с индексами [from, to): потеря кадров
	// MAC в сети у обоих svID.
	dropMixed := func(pkts []svtest.Packet, from, to int) []svtest.Packet {
		return slices.Delete(slices.Clone(pkts), from, to)
	}
	tests := []struct {
		name string
		pkts []svtest.Packet
		// want — ненулевые seqGap по svID (значения, без номеров кадров).
		want map[string][]int32
	}{
		{
			name: "один svID: норма 0",
			pkts: svtest.Generate(ethStream("AMU1", macA, 400)),
			want: map[string][]int32{"AMU1": nil},
		},
		{
			name: "два svID одного MAC: норма 0",
			pkts: two(),
			want: map[string][]int32{"AME7": nil, "AME8": nil},
		},
		{
			name: "потеря 5 кадров в сети",
			pkts: svtest.Generate(ethStream("AMU1", macA, 400),
				svtest.Defect{Kind: svtest.DefectLoss, At: 100, N: 5}),
			want: map[string][]int32{"AMU1": {5}},
		},
		{
			name: "потеря 3 кадров MAC с двумя svID",
			// Смесь чередует AME7 (чётные) и AME8 (нечётные): теряются
			// AME7, AME8, AME7 — каждый поток видит разрыв в 3 кадра MAC.
			pkts: dropMixed(two(), 200, 203),
			want: map[string][]int32{"AME7": {3}, "AME8": {3}},
		},
		{
			name: "пауза публикации: SeqNr не расходуется",
			pkts: svtest.Generate(ethStream("AMU1", macA, 400),
				svtest.Defect{Kind: svtest.DefectPause, At: 100, Dur: time.Second}),
			want: map[string][]int32{"AMU1": nil},
		},
		{
			name: "дубль кадра: −1",
			pkts: svtest.Generate(ethStream("AMU1", macA, 400),
				svtest.Defect{Kind: svtest.DefectDuplicate, At: 100}),
			want: map[string][]int32{"AMU1": {-1}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEngine(DefaultConfig(), defaultNames(1))
			log := attachSpy(e)
			feedFiles(t, e, tt.pkts)
			res := e.Finish()
			for svID, want := range tt.want {
				gaps, n := seqGaps(log, svID)
				m := mustStream(t, res, svID, Source{0, LANA})
				if uint64(n) != m.Frames-1 {
					t.Errorf("%s: переходов с SeqNr %d, ожидается %d", svID, n, m.Frames-1)
				}
				var got []int32
				for _, g := range gaps {
					got = append(got, g)
				}
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Errorf("%s: ненулевые seqGap %v (кадры %v), ожидаются %v", svID, got, gaps, want)
				}
			}
			wantCodes(t, res)
		})
	}
}

func TestSeqGapFunc(t *testing.T) {
	tests := []struct {
		name      string
		prev, cur frameObs
		want      int32
	}{
		{"перенос SeqNr через 0", frameObs{Seq: 65535, MacN: 10}, frameObs{Seq: 0, MacN: 11}, 0},
		{"потеря через перенос", frameObs{Seq: 65534, MacN: 10}, frameObs{Seq: 2, MacN: 11}, 3},
		{"другой svID между кадрами", frameObs{Seq: 10, MacN: 5}, frameObs{Seq: 12, MacN: 7}, 0},
		{"больше 2¹⁶ кадров MAC между", frameObs{Seq: 0, MacN: 1}, frameObs{Seq: 5, MacN: 1 + 65536 + 5}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := seqGap(&tt.prev, &tt.cur); got != tt.want {
				t.Errorf("seqGap = %d, ожидается %d", got, tt.want)
			}
		})
	}
}
