//go:build realdumps

package analysis

import (
	"context"
	"math"
	"sort"
	"testing"
)

// streamsOfFile — потоки файла file по svID.
func streamsOfFile(res *Result, file int) []int {
	var out []int
	for i := range res.Streams {
		if res.Streams[i].Source.File == file {
			out = append(out, i)
		}
	}
	sort.Slice(out, func(a, b int) bool { return res.Streams[out[a]].Key.SvID < res.Streams[out[b]].Key.SvID })
	return out
}

// TestWaveRealVodovod — осциллограмма и RMS на eth0 vodovod 01_48_22:
// у 8 каналов — масштаб 9-2LE и частота сети ≈ 50 Гц по Ua, у 4 каналов
// (AMU3, AMU4, AMU11) — сырые значения на уровне шума (без нагрузки) и
// ни одного периода частоты.
func TestWaveRealVodovod(t *testing.T) {
	res, open, _ := realSeries(t, "vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap")
	ctx := context.Background()
	for _, s := range streamsOfFile(res, 0) {
		m := &res.Streams[s]
		// Секунда с середины файла: на части MU в ней секундная пауза.
		from := m.FirstTS + (m.LastTS-m.FirstTS)/2
		d, err := res.RMS(ctx, RMSQuery{Stream: s, From: from, To: from + secNs, Px: 1000, Ref: -1, Open: open})
		if err != nil {
			t.Fatal(err)
		}
		w, err := res.Waveform(ctx, WaveQuery{Stream: s, From: from, To: from + secNs, Px: 1000, Open: open})
		if err != nil {
			t.Fatal(err)
		}
		n := len(d.Channels)
		t.Logf("%-5s каналов %d, отсчётов %d, RMS %.3f, частота %.4f [%.4f; %.4f] Гц, периодов %d (+%d не засчитано)",
			m.Key.SvID, n, w.Samples, d.Mean, d.Freq.Mean, d.Freq.Min, d.Freq.Max, len(d.Freq.Hz), d.Freq.Rejected)
		if w.Samples < 1000 || w.BucketNs == 0 || w.Scaled != (n == 8) || d.Scaled != (n == 8) {
			t.Fatalf("%s: отсчётов %d, корзина %d, масштаб %v", m.Key.SvID, w.Samples, w.BucketNs, w.Scaled)
		}
		switch {
		case n == 8 && d.Mean[4] > 10:
			if math.Abs(d.Freq.Mean-50) > 0.1 || len(d.Freq.Hz) < 15 || w.Channels[4].Unit != "V" {
				t.Fatalf("%s: частота %v по %d периодам", m.Key.SvID, d.Freq.Mean, len(d.Freq.Hz))
			}
		case n == 4:
			if len(d.Freq.Hz) != 0 || w.Channels[0].Unit != "raw" || d.Mean[0] > 1000 {
				t.Fatalf("%s: периодов %d, RMS %v", m.Key.SvID, len(d.Freq.Hz), d.Mean)
			}
		}
	}
}

// TestPhasorRealSmpCntShift — векторы на eth0 dumps 23_36_29: у AMU6
// и AMU9 φ меньше на ≈ 500 мкс [05, 11.5]. По меткам кадров их углы
// совпадают с соседями, по smpCnt — отстают на ≈ 9°: MU метят отсчёт
// smpCnt на 2 больше (4000 Гц, 50 Гц), а не задерживают кадры.
func TestPhasorRealSmpCntShift(t *testing.T) {
	res, open, _ := realSeries(t, "dumps/eth0_dump_23_36_29_29-10-2022.pcap")
	ctx := context.Background()
	ss := streamsOfFile(res, 0)
	first, last := int64(0), int64(math.MaxInt64)
	for _, s := range ss {
		first, last = max(first, res.Streams[s].FirstTS), min(last, res.Streams[s].LastTS)
	}
	for _, frac := range []float64{0.25, 0.5, 0.75} {
		at := first + int64(float64(last-first)*frac)
		var byBasis [2]*Phasors
		for b, basis := range []PhasorBasis{BasisSmpCnt, BasisFrame} {
			p, err := res.Phasors(ctx, PhasorQuery{
				Streams: ss, At: at, Basis: basis, Ref: ChannelRef{Stream: -1, Channel: -1}, Open: open,
			})
			if err != nil {
				t.Fatal(err)
			}
			byBasis[b] = p
		}
		for k := range ss {
			ps, pf := &byBasis[0].Streams[k], &byBasis[1].Streams[k]
			if ps.Error != "" || pf.Error != "" || len(ps.Channels) != 8 {
				continue
			}
			shift := wrapDeg(ps.Angle[4] - pf.Angle[4])
			t.Logf("%.2f %-5s φ %7.1f мкс, Ua %9.2f В ∠%7.2f° (smpCnt) ∠%7.2f° (кадр), сдвиг %6.2f°",
				frac, ps.SvID, ps.PhaseUs, ps.Mag[4], ps.Angle[4], pf.Angle[4], shift)
			want, tol := 0.0, 0.5
			if ps.SvID == "AMU6" || ps.SvID == "AMU9" {
				want = -9
			}
			switch {
			case ps.SvID == "AMU9":
				tol = 1 // Ua ≈ 0,17 В, но сигнал устойчив
			case ps.Mag[4] < 1:
				continue // AMU7: Ua ≈ 0,1–0,5 В — шум, угол случаен
			}
			if math.Abs(shift-want) > tol {
				t.Errorf("%.2f %s: сдвиг углов smpCnt − кадр %.2f°, ожидается %v°", frac, ps.SvID, shift, want)
			}
		}
	}
}
