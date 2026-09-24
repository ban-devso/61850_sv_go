//go:build realdumps

package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Приёмка группы «время» на реальных дампах [PLAN, приёмка этапа 2]:
//   - секундные паузы (эталон svbig.py: 157 пауз 1000,3–1000,8 мс) —
//     PUBLISHER_PAUSE в eth0/eth1 и WHOLE_SECOND_SKIP в prp0;
//   - CAPTURE_TIME_BACK — ровно в 2 файлах [05, 11.1];
//   - TIME_JITTER — единицы агрегированных событий на файл.
//
// С -v каждое событие группы печатается строкой «EV …» для сверки
// с выводом tools/pyref по файлам.

// realWholeSecondPauses — число секундных пауз по svbig.py (все файлы).
const realWholeSecondPauses = 157

// realTimeBackFiles — файлы с меткой времени назад по svbig.py.
var realTimeBackFiles = []string{
	"vodovod/RAS/dumps/eth1_dump_01_48_22_01-11-2022.pcap",
	"zavokz_02/RAS/dumps/eth1_dump_14_10_49_01-11-2022.pcap",
}

// realJitterMax — предел событий TIME_JITTER на файл («единицы, а не
// тысячи» [PLAN, приёмка]).
const realJitterMax = 9

// realFiles возвращает пути всех дампов из эталонных сводок svgolden.py.
func realFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(goldenDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	files := make([]string, 0, len(paths))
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
		files = append(files, g.File)
	}
	return files
}

func TestRealDumpsTiming(t *testing.T) {
	files := realFiles(t)
	if len(files) != 71 {
		t.Fatalf("дампов %d, ожидается 71", len(files))
	}
	var whole int
	back := map[string]bool{}
	total := map[Code]uint64{}
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			res := runReal(t, DefaultConfig(), f)
			lre := strings.HasPrefix(filepath.Base(f), "prp0")
			for _, ev := range res.Events {
				if !isTimeCode(ev.Code) {
					continue
				}
				total[ev.Code] += uint64(ev.Count)
				at := ev.StartTS - res.Files[0].FirstTS
				t.Logf("EV %s|%s|%s|%d|%d|%d|%d|%d|%d|%d|%d|%d|%.3f", f, ev.Code, ev.Stream.SvID, ev.StartFrame,
					ev.EndFrame, ev.Dt, ev.Before, ev.After, ev.LostByCnt, ev.LostByTime, ev.SeqGap, ev.Count,
					float64(at)/1e6)
				switch ev.Code {
				case CodeCaptureTimeBack:
					back[f] = true
				case CodeSmpCntGap:
					// Разрывы только по счётчику на этих данных — артефакт
					// старта захвата [05, 11.4].
					if at >= DefaultConfig().StartArtifact.Nanoseconds() {
						t.Errorf("%s кадр %d: SMPCNT_GAP через %d нс от начала файла", ev.Stream.SvID, ev.EndFrame, at)
					}
				case CodePublisherPause, CodeWholeSecondSkip, CodeStreamLost:
					if ev.Seconds != 1 {
						continue
					}
					whole++
					want := CodePublisherPause
					if lre {
						want = CodeWholeSecondSkip
					}
					if ev.Code != want {
						t.Errorf("%s кадр %d: секундная пауза %s, ожидается %s", ev.Stream.SvID, ev.EndFrame, ev.Code, want)
					}
				default:
				}
			}
			if n := res.Counts[CodeTimeJitter]; n > 0 {
				var evs int
				for _, ev := range res.Events {
					if ev.Code == CodeTimeJitter {
						evs++
					}
				}
				t.Logf("TIME_JITTER: событий %d, переходов %d", evs, n)
				if evs > realJitterMax {
					t.Errorf("TIME_JITTER: %d событий, ожидается не больше %d", evs, realJitterMax)
				}
			}
		})
	}
	if whole != realWholeSecondPauses {
		t.Errorf("секундных пауз %d, по svbig.py %d", whole, realWholeSecondPauses)
	}
	if len(back) != len(realTimeBackFiles) {
		t.Errorf("CAPTURE_TIME_BACK в файлах %v, ожидается %v", back, realTimeBackFiles)
	}
	for _, f := range realTimeBackFiles {
		if !back[f] {
			t.Errorf("нет CAPTURE_TIME_BACK в %s", f)
		}
	}
	t.Logf("секундных пауз %d; событий по кодам %v", whole, total)
}

// isTimeCode сообщает, относится ли код к группе «время».
func isTimeCode(c Code) bool {
	for _, tc := range timeCodes {
		if c == tc {
			return true
		}
	}
	return false
}
