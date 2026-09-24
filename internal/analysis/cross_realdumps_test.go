//go:build realdumps

package analysis

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Приёмка межпотоковых детекторов на реальных дампах [PLAN, приёмка
// этапа 2]: CAPTURE_LOSS для разрывов в начале захвата [05, 11.4]
// и SMPCNT0_PHASE [05, 11.5]. Эталон φ — вывод tools/pyref/svphase.py;
// при заданной переменной SVPHASE_REF (путь к его выводу по всем дампам)
// медиана φ каждого потока сверяется с ним.

// realFiles возвращает пути всех дампов (относительно testdata/real) по
// эталонным сводкам.
func realFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(goldenDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // путь из каталога эталонов
		if err != nil {
			t.Fatal(err)
		}
		var g struct {
			File string `json:"file"`
		}
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		out = append(out, g.File)
	}
	sort.Strings(out)
	return out
}

// runRealGaps — runReal с временным классификатором разрывов.
func runRealGaps(t *testing.T, path string) *Result {
	t.Helper()
	e := newRealEngine(t, DefaultConfig(), path)
	attachTestGaps(e)
	src, closeAll := openReal(t, path)
	defer closeAll()
	if err := e.run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	return e.Finish()
}

// phaseKey — svID и φ события SMPCNT0_PHASE.
func phaseEvents(res *Result) map[string]Event {
	out := map[string]Event{}
	for _, ev := range eventsByCode(res)[CodeSmpCnt0Phase] {
		if ev.Flags&FlagPhaseJump == 0 {
			out[ev.Stream.SvID] = ev
		}
	}
	return out
}

func TestRealDumpsPhase(t *testing.T) {
	ref := loadPhaseRef(t)
	type want struct {
		sev   Severity
		flags EventFlags
	}
	accept := map[string]map[string]want{
		"dump (1).pcap": {
			"AME1": {Error, 0}, "AME2": {Error, 0}, "AME3": {Error, 0}, "AME4": {Error, 0},
		},
		"dumps/eth0_dump_23_36_29_29-10-2022.pcap": {
			"AMU6": {Warning, FlagSamplePeriodMultiple}, "AMU9": {Warning, FlagSamplePeriodMultiple},
		},
		"xun.pcap":  {},
		"dump.pcap": {},
	}
	var files, withEvents, jumps int
	for _, f := range realFiles(t) {
		t.Run(f, func(t *testing.T) {
			res := runReal(t, DefaultConfig(), f)
			files++
			evs := phaseEvents(res)
			if len(evs) > 0 {
				withEvents++
			}
			var log []string
			for _, ev := range eventsByCode(res)[CodeSmpCnt0Phase] {
				if ev.Flags&FlagPhaseJump != 0 {
					jumps++
					log = append(log, fmt.Sprintf("скачок %s %.1f→%.1f мкс", ev.Stream.SvID,
						float64(ev.Before)/1e3, float64(ev.After)/1e3))
					continue
				}
				log = append(log, fmt.Sprintf("%s %s d=%.1f мкс%s", ev.Stream.SvID, ev.Severity,
					float64(ev.After-ev.Before)/1e3, flagStr(ev.Flags)))
			}
			sort.Strings(log)
			if len(log) > 0 {
				t.Logf("SMPCNT0_PHASE: %s", strings.Join(log, "; "))
			}
			if w, ok := accept[f]; ok {
				if len(evs) != len(w) {
					t.Errorf("событий φ %d, ожидается %d", len(evs), len(w))
				}
				for id, x := range w {
					if ev, ok := evs[id]; !ok || ev.Severity != x.sev || ev.Flags != x.flags {
						t.Errorf("%s: %+v, ожидается %v", id, ev, x)
					}
				}
			}
			checkPhaseRef(t, res, ref[f])
		})
	}
	t.Logf("файлов %d, с событиями φ по группе %d, скачков %d", files, withEvents, jumps)
}

func flagStr(f EventFlags) string {
	if f&FlagSamplePeriodMultiple != 0 {
		return " кратно"
	}
	return ""
}

// phaseRef — медиана φ потоков файла по svphase.py, мкс, по svID.
type phaseRef map[string]float64

// loadPhaseRef читает вывод svphase.py из SVPHASE_REF (nil — не задан).
func loadPhaseRef(t *testing.T) map[string]phaseRef {
	t.Helper()
	path := os.Getenv("SVPHASE_REF")
	if path == "" {
		return nil
	}
	fh, err := os.Open(path) //nolint:gosec // путь задаёт разработчик
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	re := regexp.MustCompile(`^\s+(\S+)\s+rate=\d+.*median=([\d.]+)us`)
	out := map[string]phaseRef{}
	var cur phaseRef
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := sc.Text()
		if name, ok := strings.CutPrefix(line, "== testdata/real/"); ok {
			cur = phaseRef{}
			out[name] = cur
			continue
		}
		if m := re.FindStringSubmatch(line); m != nil && cur != nil {
			v, err := strconv.ParseFloat(m[2], 64)
			if err != nil {
				t.Fatal(err)
			}
			cur[m[1]] = v
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// checkPhaseRef сверяет медианы φ потоков с эталоном (φ в svphase.py —
// медиана по всем кадрам; допуск — единицы мкс).
func checkPhaseRef(t *testing.T, res *Result, ref phaseRef) {
	t.Helper()
	if ref == nil {
		return
	}
	const tol = 3.0 // мкс
	for i := range res.Streams {
		m := &res.Streams[i]
		want, ok := ref[m.Key.SvID]
		if !ok {
			t.Errorf("%s: нет в эталоне", m.Key.SvID)
			continue
		}
		got := float64(m.Phase.Median) / 1e3
		d := got - want
		if d > 5e5 {
			d -= 1e6
		} else if d < -5e5 {
			d += 1e6
		}
		if d > tol || d < -tol {
			t.Errorf("%s: φ %.1f мкс, эталон %.1f мкс", m.Key.SvID, got, want)
		}
	}
}

func TestRealDumpsCaptureLoss(t *testing.T) {
	for _, f := range realFiles(t) {
		t.Run(f, func(t *testing.T) {
			res := runRealGaps(t, f)
			fi := res.Files[0]
			start := fi.FirstTS + DefaultConfig().StartArtifact.Nanoseconds()
			var log []string
			for _, ev := range res.Events {
				switch ev.Code {
				case CodeCaptureLoss, CodeSmpCntGap, CodeStreamLost, CodePublisherPause, CodeWholeSecondSkip:
				default:
					continue
				}
				when := "старт"
				if ev.StartTS >= start {
					when = fmt.Sprintf("%.3f с", float64(ev.StartTS-fi.FirstTS)/1e9)
				}
				log = append(log, fmt.Sprintf("%s %s %s кадры %d–%d dt=%.2f мс flags=%b", when, ev.Code,
					ev.Stream.SvID, ev.StartFrame, ev.EndFrame, float64(ev.Dt)/1e6, ev.Flags))
			}
			if len(log) > 0 {
				t.Logf("файл: %+v\n%s", fi.Capture, strings.Join(log, "\n"))
			}
		})
	}
}
