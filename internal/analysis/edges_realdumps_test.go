//go:build realdumps

package analysis

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRealDumpsStreamEdges — края потоков в файле [PLAN, уточнения п. 12]
// на реальных дампах: на PRP-площадках (все дампы, кроме трёх в корне
// testdata/real) часть MU начинает писать на границе секунды через
// 0,8–0,9 с после старта файла; в dumps/*23_54_13* AMU1, AMU5 и AMU9
// кончаются примерно за 35 мс до конца файла. Событий края не дают.
func TestRealDumpsStreamEdges(t *testing.T) {
	var files, late, lateFiles int
	lo, hi := time.Hour, time.Duration(0)
	for _, p := range realFiles(t) {
		if !strings.Contains(p, "/") {
			continue // dump.pcap, dump (1).pcap, xun.pcap — не PRP-площадки
		}
		files++
		res := runReal(t, DefaultConfig(), p)
		n := 0
		for i := range res.Streams {
			m := &res.Streams[i]
			d := time.Duration(m.StartDelay)
			if d >= 800*time.Millisecond && d <= 910*time.Millisecond {
				n++
				lo, hi = min(lo, d), max(hi, d)
			}
			if m.EndEarly > int64(10*time.Millisecond) {
				t.Logf("%s %s %+v: начало через %v, конец за %v", p, m.Key.SvID, m.Source,
					time.Duration(m.StartDelay), time.Duration(m.EndEarly))
			}
		}
		late += n
		if n > 0 {
			lateFiles++
		}
		if strings.Contains(filepath.Base(p), "23_54_13") {
			checkEndEarly(t, p, res)
		}
	}
	t.Logf("файлов PRP-площадок %d; потоков с началом через 0,8–0,91 с: %d в %d файлах, %v…%v",
		files, late, lateFiles, lo, hi)
	// Эталон пересчитан tools/pyref/svedges.py: 222 потока в 68 файлах,
	// 817–904 мс; в *23_54_13* AMU1/5/9 — 34,9–35,7 мс до конца.
	if files != 68 || late != 222 || lateFiles != 68 ||
		lo < 817*time.Millisecond || hi > 905*time.Millisecond {
		t.Errorf("файлов %d, поздних начал %d в %d файлах (%v…%v), ожидается 68, 222 в 68, 817…904 мс",
			files, late, lateFiles, lo, hi)
	}
	// Пара eth0 + eth1: объединённый поток — от позднего конца файлов пары.
	res := runReal(t, DefaultConfig(), "dumps/eth0_dump_23_54_13_29-10-2022.pcap",
		"dumps/eth1_dump_23_54_13_29-10-2022.pcap")
	checkEndEarly(t, "dumps/*23_54_13* (eth0 + eth1)", res)
}

// checkEndEarly: в dumps/*23_54_13* AMU1, AMU5 и AMU9 кончаются за
// 30–40 мс до конца файла, остальные потоки — у конца файла.
func checkEndEarly(t *testing.T, p string, res *Result) {
	t.Helper()
	for i := range res.Streams {
		m := &res.Streams[i]
		early := time.Duration(m.EndEarly)
		switch m.Key.SvID {
		case "AMU1", "AMU5", "AMU9":
			if early < 30*time.Millisecond || early > 40*time.Millisecond {
				t.Errorf("%s %s: конец за %v до конца файла, ожидается ≈ 35 мс", p, m.Key.SvID, early)
			}
		default:
			if early > time.Millisecond {
				t.Errorf("%s %s: конец за %v до конца файла", p, m.Key.SvID, early)
			}
		}
	}
}
