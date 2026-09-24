//go:build realdumps

package analysis

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Группа «синхронизация и PRP» на реальных дампах. Эталон —
// tools/pyref/svprp.py (seq и pairs); числа пересчитываются им.

// realSeqRef — разрывы SeqNr среди кадров SV файла: число, сумма
// пропущенных, начавшихся в первые 50 мс файла и объяснённых кадрами не SV
// с RCT того же src MAC (supervision 0x88FB), которых ядро не видит.
type realSeqRef struct {
	gaps, lost, start50, nonSV int
}

// svprp.py seq testdata/real.
var realSeqGaps = map[string]realSeqRef{
	"dumps/eth0_dump_23_36_27_29-10-2022.pcap":                    {11, 11, 1, 10},
	"dumps/eth0_dump_23_36_29_29-10-2022.pcap":                    {19, 19, 9, 10},
	"dumps/eth0_dump_23_37_49_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_37_57_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_37_59_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_38_21_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_39_15_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_39_17_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_45_31_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_45_33_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth0_dump_23_54_13_29-10-2022.pcap":                    {19, 19, 9, 10},
	"dumps/eth0_dump_23_54_16_29-10-2022.pcap":                    {24, 24, 7, 17},
	"dumps/eth0_dump_23_54_34_29-10-2022.pcap":                    {19, 19, 0, 19},
	"dumps/eth1_dump_23_36_27_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_36_29_29-10-2022.pcap":                    {19, 28, 9, 10},
	"dumps/eth1_dump_23_37_49_29-10-2022.pcap":                    {11, 11, 1, 10},
	"dumps/eth1_dump_23_37_57_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_37_59_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_38_21_29-10-2022.pcap":                    {12, 12, 2, 10},
	"dumps/eth1_dump_23_39_15_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_39_17_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_45_31_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_45_33_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_54_13_29-10-2022.pcap":                    {10, 10, 0, 10},
	"dumps/eth1_dump_23_54_16_29-10-2022.pcap":                    {24, 38, 7, 17},
	"dumps/eth1_dump_23_54_34_29-10-2022.pcap":                    {20, 20, 1, 19},
	"tavriya/RAS/dumps/eth0_dump_01_34_53_01-11-2022.pcap":        {17, 17, 0, 17},
	"tavriya/RAS/dumps/eth1_dump_01_34_53_01-11-2022.pcap":        {17, 17, 0, 17},
	"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_51_05-11-2022.pcap": {17, 17, 4, 13},
	"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_53_05-11-2022.pcap": {23, 23, 7, 16},
	"tavriya_upd_01/RAS/dumps/eth0_dump_23_22_33_05-11-2022.pcap": {15, 15, 0, 15},
	"tavriya_upd_01/RAS/dumps/eth1_dump_09_33_51_05-11-2022.pcap": {13, 13, 0, 13},
	"tavriya_upd_01/RAS/dumps/eth1_dump_09_33_53_05-11-2022.pcap": {23, 30, 7, 16},
	"tavriya_upd_01/RAS/dumps/eth1_dump_23_22_33_05-11-2022.pcap": {21, 33, 6, 15},
	"vodovod/RAS/dumps/eth0_dump_01_45_08_01-11-2022.pcap":        {19, 19, 8, 11},
	"vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap":        {32, 32, 10, 22},
	"vodovod/RAS/dumps/eth0_dump_01_48_24_01-11-2022.pcap":        {11, 11, 0, 11},
	"vodovod/RAS/dumps/eth1_dump_01_45_08_01-11-2022.pcap":        {11, 11, 0, 11},
	"vodovod/RAS/dumps/eth1_dump_01_48_22_01-11-2022.pcap":        {11, 11, 0, 11},
	"vodovod/RAS/dumps/eth1_dump_01_48_24_01-11-2022.pcap":        {19, 20, 8, 11},
	"zavokz_02/RAS/dumps/eth0_dump_14_10_49_01-11-2022.pcap":      {10, 10, 0, 10},
	"zavokz_02/RAS/dumps/eth0_dump_14_11_07_01-11-2022.pcap":      {10, 10, 0, 10},
	"zavokz_02/RAS/dumps/eth0_dump_14_11_09_01-11-2022.pcap":      {10, 10, 0, 10},
	"zavokz_02/RAS/dumps/eth1_dump_14_10_49_01-11-2022.pcap":      {19, 19, 9, 10},
	"zavokz_02/RAS/dumps/eth1_dump_14_11_07_01-11-2022.pcap":      {10, 10, 0, 10},
	"zavokz_02/RAS/dumps/eth1_dump_14_11_09_01-11-2022.pcap":      {12, 12, 2, 10},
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

// realFiles возвращает все дампы testdata/real относительно него.
func realFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(realDir+"/", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".pcap") {
			rel, err := filepath.Rel(realDir, p)
			if err != nil {
				return err
			}
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 71 {
		t.Fatalf("дампов %d, ожидается 71", len(out))
	}
	return out
}

// TestRealDumpsSyncPRPSeqGap: SYNC_CHANGE нет (smpSynch = 1 во всех кадрах
// [05, 11.1]); PRP_SEQ_GAP по файлам совпадает с эталоном: число событий,
// сумма SeqGap и число артефактов старта (I, FlagStartArtifact); в файлах
// без RCT событий нет.
func TestRealDumpsSyncPRPSeqGap(t *testing.T) {
	var gaps, start, nonSV int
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
			for _, ev := range eventsByCode(res)[CodePRPSeqGap] {
				got.gaps++
				got.lost += int(ev.SeqGap)
				if ev.Flags&FlagStartArtifact != 0 {
					got.start50++
					if ev.Severity != Info {
						t.Errorf("артефакт старта с серьёзностью %s", ev.Severity)
					}
				}
			}
			got.nonSV = ref.nonSV
			if got != ref {
				t.Errorf("PRP_SEQ_GAP {событий, сумма, в первые 50 мс}: %v, эталон %v", got, ref)
			}
			gaps += got.gaps
			start += got.start50
			nonSV += ref.nonSV
		})
	}
	t.Logf("PRP_SEQ_GAP: %d событий, из них в первые 50 мс %d; %d разрывов — кадры supervision "+
		"того же src MAC, которых ядро не передаёт группе", gaps, start, nonSV)
}

// TestRealDumpsPRPPairs: объединённый поток 23 пар eth0/eth1 — число пар
// отсчётов и отсчётов только в одной LAN совпадает с эталоном; все
// PRP_LAN_MISSING — артефакты старта захвата (первые 50 мс файла LAN без
// отсчёта), края захвата событий не дают.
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
			var cnt uint64
			for _, ev := range eventsByCode(res)[CodePRPLanMissing] {
				cnt += uint64(ev.Count)
				events++
				if ev.Flags&FlagStartArtifact == 0 || ev.Severity != Info || ev.Source.File != CombinedFile {
					t.Errorf("PRP_LAN_MISSING не артефакт старта: %+v", ev)
				}
			}
			if cnt != p.onlyA+p.onlyB {
				t.Errorf("PRP_LAN_MISSING: %d отсчётов, эталон %d", cnt, p.onlyA+p.onlyB)
			}
			samples += int(cnt)
		})
	}
	t.Logf("PRP_LAN_MISSING: %d событий, %d отсчётов, все в первые 50 мс файла", events, samples)
}
