//go:build realdumps

package analysis

import (
	"strings"
	"testing"
)

// Группа «синхронизация и PRP» на реальных дампах. Эталон —
// tools/pyref/svprp.py (seq и pairs); числа пересчитываются им.

// realSeqRef — разрывы SeqNr файла по всем кадрам с RCT (SV и не SV,
// например supervision 0x88FB, того же src MAC): число, сумма пропущенных
// и число начавшихся в первые 50 мс файла.
type realSeqRef struct {
	gaps, lost, start50 int
}

// svprp.py seqall testdata/real. Кадры supervision закрывают все разрывы
// среди одних кадров SV (svprp.py seq: 658), кроме артефактов старта.
var realSeqGaps = map[string]realSeqRef{
	"dumps/eth0_dump_23_36_27_29-10-2022.pcap":                    {1, 1, 1},
	"dumps/eth0_dump_23_36_29_29-10-2022.pcap":                    {9, 9, 9},
	"dumps/eth0_dump_23_37_49_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_37_57_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_37_59_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_38_21_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_39_15_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_39_17_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_45_31_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_45_33_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth0_dump_23_54_13_29-10-2022.pcap":                    {9, 9, 9},
	"dumps/eth0_dump_23_54_16_29-10-2022.pcap":                    {7, 7, 7},
	"dumps/eth0_dump_23_54_34_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_36_27_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_36_29_29-10-2022.pcap":                    {9, 18, 9},
	"dumps/eth1_dump_23_37_49_29-10-2022.pcap":                    {1, 1, 1},
	"dumps/eth1_dump_23_37_57_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_37_59_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_38_21_29-10-2022.pcap":                    {2, 2, 2},
	"dumps/eth1_dump_23_39_15_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_39_17_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_45_31_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_45_33_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_54_13_29-10-2022.pcap":                    {0, 0, 0},
	"dumps/eth1_dump_23_54_16_29-10-2022.pcap":                    {7, 21, 7},
	"dumps/eth1_dump_23_54_34_29-10-2022.pcap":                    {1, 1, 1},
	"tavriya/RAS/dumps/eth0_dump_01_34_53_01-11-2022.pcap":        {0, 0, 0},
	"tavriya/RAS/dumps/eth1_dump_01_34_53_01-11-2022.pcap":        {0, 0, 0},
	"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_51_05-11-2022.pcap": {4, 4, 4},
	"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_53_05-11-2022.pcap": {7, 7, 7},
	"tavriya_upd_01/RAS/dumps/eth0_dump_23_22_33_05-11-2022.pcap": {0, 0, 0},
	"tavriya_upd_01/RAS/dumps/eth1_dump_09_33_51_05-11-2022.pcap": {0, 0, 0},
	"tavriya_upd_01/RAS/dumps/eth1_dump_09_33_53_05-11-2022.pcap": {7, 14, 7},
	"tavriya_upd_01/RAS/dumps/eth1_dump_23_22_33_05-11-2022.pcap": {6, 18, 6},
	"vodovod/RAS/dumps/eth0_dump_01_45_08_01-11-2022.pcap":        {8, 8, 8},
	"vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap":        {10, 10, 10},
	"vodovod/RAS/dumps/eth0_dump_01_48_24_01-11-2022.pcap":        {0, 0, 0},
	"vodovod/RAS/dumps/eth1_dump_01_45_08_01-11-2022.pcap":        {0, 0, 0},
	"vodovod/RAS/dumps/eth1_dump_01_48_22_01-11-2022.pcap":        {0, 0, 0},
	"vodovod/RAS/dumps/eth1_dump_01_48_24_01-11-2022.pcap":        {8, 9, 8},
	"zavokz_02/RAS/dumps/eth0_dump_14_10_49_01-11-2022.pcap":      {0, 0, 0},
	"zavokz_02/RAS/dumps/eth0_dump_14_11_07_01-11-2022.pcap":      {0, 0, 0},
	"zavokz_02/RAS/dumps/eth0_dump_14_11_09_01-11-2022.pcap":      {0, 0, 0},
	"zavokz_02/RAS/dumps/eth1_dump_14_10_49_01-11-2022.pcap":      {9, 9, 9},
	"zavokz_02/RAS/dumps/eth1_dump_14_11_07_01-11-2022.pcap":      {0, 0, 0},
	"zavokz_02/RAS/dumps/eth1_dump_14_11_09_01-11-2022.pcap":      {2, 2, 2},
}

// realPairRef — пара eth0/eth1 одного захвата: отсчётов в обеих LAN
// и отсчётов только в A или только в B в середине (не на краях захвата).
type realPairRef struct {
	eth0         string
	pairs        uint64
	onlyA, onlyB uint64
}

// svprp.py pairs testdata/real.
var realPairs = []realPairRef{
	{"dumps/eth0_dump_23_36_27_29-10-2022.pcap", 80558, 0, 1},
	{"dumps/eth0_dump_23_36_29_29-10-2022.pcap", 112484, 18, 9},
	{"dumps/eth0_dump_23_37_49_29-10-2022.pcap", 110008, 1, 0},
	{"dumps/eth0_dump_23_37_57_29-10-2022.pcap", 88071, 0, 0},
	{"dumps/eth0_dump_23_37_59_29-10-2022.pcap", 109996, 0, 0},
	{"dumps/eth0_dump_23_38_21_29-10-2022.pcap", 113851, 2, 0},
	{"dumps/eth0_dump_23_39_15_29-10-2022.pcap", 83101, 0, 0},
	{"dumps/eth0_dump_23_39_17_29-10-2022.pcap", 112587, 0, 0},
	{"dumps/eth0_dump_23_45_31_29-10-2022.pcap", 76344, 0, 0},
	{"dumps/eth0_dump_23_45_33_29-10-2022.pcap", 86868, 0, 0},
	{"dumps/eth0_dump_23_54_13_29-10-2022.pcap", 88051, 0, 9},
	{"dumps/eth0_dump_23_54_16_29-10-2022.pcap", 106222, 21, 7},
	{"dumps/eth0_dump_23_54_34_29-10-2022.pcap", 112581, 0, 0},
	{"tavriya/RAS/dumps/eth0_dump_01_34_53_01-11-2022.pcap", 100681, 0, 0},
	{"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_51_05-11-2022.pcap", 71702, 0, 4},
	{"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_53_05-11-2022.pcap", 97153, 14, 7},
	{"tavriya_upd_01/RAS/dumps/eth0_dump_23_22_33_05-11-2022.pcap", 70500, 18, 0},
	{"vodovod/RAS/dumps/eth0_dump_01_45_08_01-11-2022.pcap", 85822, 0, 8},
	{"vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap", 84584, 0, 10},
	{"vodovod/RAS/dumps/eth0_dump_01_48_24_01-11-2022.pcap", 118026, 9, 0},
	{"zavokz_02/RAS/dumps/eth0_dump_14_10_49_01-11-2022.pcap", 113823, 9, 0},
	{"zavokz_02/RAS/dumps/eth0_dump_14_11_07_01-11-2022.pcap", 77858, 0, 0},
	{"zavokz_02/RAS/dumps/eth0_dump_14_11_09_01-11-2022.pcap", 89926, 2, 0},
}

// TestRealDumpsSyncPRPSeqGap: SYNC_CHANGE нет (smpSynch = 1 во всех кадрах
// [05, 11.1]); разрывы SeqNr по файлам совпадают с эталоном: число
// разрывов и сумма пропущенных SeqNr — по метрикам SeqGaps/SeqLost (все
// разрывы на дампах закрыты кадром с разрывом потока, поэтому они —
// атрибут SeqGap событий разрыва, а не PRP_SEQ_GAP [PLAN, уточнения п. 8]:
// число событий PRP_SEQ_GAP сверяет приёмка). start50 — разрывов SeqNr
// в первые 50 мс: у стольких событий разрыва с артефактом старта SeqGap > 0.
func TestRealDumpsSyncPRPSeqGap(t *testing.T) {
	var gaps, start int
	for _, f := range realFiles(t) {
		t.Run(f, func(t *testing.T) {
			res := runReal(t, DefaultConfig(), f)
			if n := res.Counts[CodeSyncChange]; n != 0 {
				t.Errorf("SYNC_CHANGE: %d", n)
			}
			for i := range res.Streams {
				if m := &res.Streams[i]; m.Sync.First != 1 || m.Sync.Last != 1 || m.Sync.Changes != 0 {
					t.Errorf("%s: smpSynch %+v", m.Key.SvID, m.Sync)
				}
			}
			if n := res.Counts[CodePRPLanMissing]; n != 0 {
				t.Errorf("PRP_LAN_MISSING в одном файле: %d", n)
			}
			ref := realSeqGaps[f]
			var got realSeqRef
			for i := range res.Streams {
				m := &res.Streams[i]
				// На дампах у каждого src MAC один svID: метрики MAC не
				// повторяются между потоками.
				for _, l := range [2]PRPLANMetrics{m.PRP.A, m.PRP.B} {
					got.gaps += int(l.SeqGaps) //nolint:gosec // мало
					got.lost += int(l.SeqLost) //nolint:gosec // мало
				}
			}
			for i := range res.Events {
				if ev := &res.Events[i]; ev.SeqGap > 0 && ev.Flags.Has(FlagStartArtifact) {
					got.start50++
				}
			}
			if got != ref {
				t.Errorf("PRP_SEQ_GAP {разрывов, сумма, в первые 50 мс}: %v, эталон %v", got, ref)
			}
			gaps += got.gaps
			start += got.start50
		})
	}
	t.Logf("PRP_SEQ_GAP: %d разрывов, из них в первые 50 мс %d", gaps, start)
}

// TestRealDumpsPRPPairs: объединённый поток 23 пар eth0/eth1 — число пар
// отсчётов и отсчётов только в одной LAN совпадает с эталоном; все такие
// отсчёты — артефакты старта захвата (первые 50 мс файла LAN без отсчёта):
// они только в метриках, событий PRP_LAN_MISSING нет [PLAN, уточнения
// п. 8], края захвата событий не дают.
func TestRealDumpsPRPPairs(t *testing.T) {
	var events, samples int
	for _, p := range realPairs {
		t.Run(p.eth0, func(t *testing.T) {
			eth1 := strings.Replace(p.eth0, "eth0_", "eth1_", 1)
			res := runReal(t, DefaultConfig(), p.eth0, eth1)
			var pairs, onlyA, onlyB uint64
			for i := range res.Streams {
				m := &res.Streams[i]
				if m.Source.File != CombinedFile {
					continue
				}
				pairs += m.PRP.Pairs
				onlyA += m.PRP.OnlyA
				onlyB += m.PRP.OnlyB
			}
			if pairs != p.pairs || onlyA != p.onlyA || onlyB != p.onlyB {
				t.Errorf("пар %d, только A %d, только B %d; эталон %d, %d, %d",
					pairs, onlyA, onlyB, p.pairs, p.onlyA, p.onlyB)
			}
			for _, ev := range eventsByCode(res)[CodePRPLanMissing] {
				events++
				t.Errorf("PRP_LAN_MISSING: %+v", ev)
			}
			samples += int(onlyA + onlyB) //nolint:gosec // мало
		})
	}
	t.Logf("PRP_LAN_MISSING: %d событий; отсчётов только в одной LAN (артефакт старта, метрики) %d",
		events, samples)
}
