//go:build realdumps

package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Группа «формат и счётчик» на реальных дампах. Эталон пересчитан
// tools/pyref/svcnt.py (разбор svscan.read_pcap, поток — svID, src MAC,
// LanId): ошибок формата, SMPCNT_RANGE и SMPCNT_BACK нет (спады 2 → 0
// и 3 → 0 у svcnt.py — через секундные паузы [05, 11.3], это разрывы
// по времени); оба дубля — утечки через LRE в prp0 [05, 11.2]: PRP_DUP_LEAK
// вместо DUPLICATE [PLAN, уточнения п. 17].

// realDup — дубль эталона: файл, svID, номер кадра дубля, smpCnt, dt в мкс.
type realDup struct {
	file, svID string
	frame      uint64
	cnt        int64
	dtUs       int64
}

var realDups = []realDup{
	{"dumps/prp0_dump_23_36_29_29-10-2022.pcap", "AMU9", 66605, 3619, 27},
	{"zavokz_02/RAS/dumps/prp0_dump_14_11_07_01-11-2022.pcap", "AMU7", 63973, 3617, 18},
}

func TestRealDumpsCounter(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(goldenDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 71 {
		t.Fatalf("эталонных сводок %d, ожидается 71", len(paths))
	}
	var found int
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // путь из каталога эталонов
		if err != nil {
			t.Fatal(err)
		}
		var g struct {
			File string `json:"file"`
		}
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		t.Run(g.File, func(t *testing.T) {
			res := runReal(t, DefaultConfig(), g.File)
			var dup *realDup
			for i := range realDups {
				if realDups[i].file == g.File {
					dup = &realDups[i]
				}
			}
			wantCounterCodes(t, res)
			for i := range res.Streams {
				m := &res.Streams[i]
				if m.Counter.Tags.String() != "80 82 83 85 87" || m.Counter.ConfRevFirst != 1 {
					t.Errorf("%s: теги %q, confRev %d", m.Key.SvID, m.Counter.Tags, m.Counter.ConfRevFirst)
				}
			}
			if dup == nil {
				return
			}
			evs := eventsByCode(res)[CodePRPDupLeak]
			if len(evs) != 1 {
				t.Fatalf("PRP_DUP_LEAK: %d событий", len(evs))
			}
			ev := &evs[0]
			if ev.Stream.SvID != dup.svID || ev.EndFrame != dup.frame || ev.After != dup.cnt ||
				(ev.Dt+500)/1000 != dup.dtUs || ev.Source.LAN != LANNone {
				t.Errorf("PRP_DUP_LEAK %s кадр %d smpCnt %d dt %d нс; эталон %+v",
					ev.Stream.SvID, ev.EndFrame, ev.After, ev.Dt, *dup)
			}
			found++
		})
	}
	if found != len(realDups) {
		t.Errorf("найдено дублей %d из %d", found, len(realDups))
	}
}
