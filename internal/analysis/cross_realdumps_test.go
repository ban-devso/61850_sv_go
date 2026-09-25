//go:build realdumps

package analysis

import (
	"bufio"
	"fmt"
	"os"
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

// phaseEvents — события SMPCNT0_PHASE по группе (не скачки) по svID.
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
	// dump (1).pcap — раскол 4/4: одно событие файла без потока [PLAN,
	// уточнения п. 6]; полная сверка по участкам — приёмка (svphase2.py).
	accept := map[string]map[string]want{
		"dump (1).pcap": {"": {Error, 0}},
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
	defer func() { _ = fh.Close() }()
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

// realStartLoss — разрывы smpCnt в первые 50 мс по svgap2.py (early), которые
// совпали у ≥ 50 % начатых потоков файла: все они — CAPTURE_LOSS с флагом
// старта. В dump (1).pcap это 8 STREAM_LOST кадров 49–56 [05, 11.4].
var realStartLoss = map[string]int{
	"dump (1).pcap": 8,
	"dumps/eth0_dump_23_36_29_29-10-2022.pcap":                    9,
	"dumps/eth0_dump_23_54_13_29-10-2022.pcap":                    9,
	"dumps/eth0_dump_23_54_16_29-10-2022.pcap":                    7,
	"dumps/eth1_dump_23_36_29_29-10-2022.pcap":                    9,
	"dumps/eth1_dump_23_54_16_29-10-2022.pcap":                    7,
	"dumps/prp0_dump_23_37_49_29-10-2022.pcap":                    8,
	"dumps/prp0_dump_23_39_17_29-10-2022.pcap":                    9,
	"dumps/prp0_dump_23_45_31_29-10-2022.pcap":                    9,
	"dumps/prp0_dump_23_54_16_29-10-2022.pcap":                    7,
	"tavriya/RAS/dumps/prp0_dump_01_34_53_01-11-2022.pcap":        8,
	"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_51_05-11-2022.pcap": 4,
	"tavriya_upd_01/RAS/dumps/eth0_dump_09_33_53_05-11-2022.pcap": 7,
	"tavriya_upd_01/RAS/dumps/eth1_dump_09_33_53_05-11-2022.pcap": 7,
	"tavriya_upd_01/RAS/dumps/eth1_dump_23_22_33_05-11-2022.pcap": 6,
	"vodovod/RAS/dumps/eth0_dump_01_45_08_01-11-2022.pcap":        8,
	"vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap":        10,
	"vodovod/RAS/dumps/eth1_dump_01_48_24_01-11-2022.pcap":        8,
	"vodovod/RAS/dumps/prp0_dump_01_48_22_01-11-2022.pcap":        10,
	"zavokz_02/RAS/dumps/eth1_dump_14_10_49_01-11-2022.pcap":      9,
	"zavokz_02/RAS/dumps/eth1_dump_14_11_09_01-11-2022.pcap":      2,
	"zavokz_02/RAS/dumps/prp0_dump_14_10_49_01-11-2022.pcap":      9,
	"zavokz_02/RAS/dumps/prp0_dump_14_11_09_01-11-2022.pcap":      2,
}

// realStartSingle — разрывы smpCnt в первые 50 мс (svgap2.py early) у одного
// или двух потоков из 9–10 начатых: доли не хватает, но одиночный разрыв
// в первые 50 мс — тоже CAPTURE_LOSS с артефактом старта [PLAN, уточнения
// п. 9]; SMPCNT_GAP в начале файлов нет.
var realStartSingle = map[string][]string{
	"dumps/eth0_dump_23_36_27_29-10-2022.pcap": {"AMU8"},
	"dumps/eth1_dump_23_37_49_29-10-2022.pcap": {"AMU10"},
	"dumps/eth1_dump_23_38_21_29-10-2022.pcap": {"AMU10", "AMU2"},
	"dumps/eth1_dump_23_54_34_29-10-2022.pcap": {"AMU10"},
	"xun.pcap": {"AME20"},
}

func TestRealDumpsCaptureLoss(t *testing.T) {
	var total int
	for _, f := range realFiles(t) {
		t.Run(f, func(t *testing.T) {
			res := runReal(t, DefaultConfig(), f)
			fi := res.Files[0]
			start := fi.FirstTS + DefaultConfig().StartArtifact.Nanoseconds()
			var loss int
			var single []string
			for _, ev := range res.Events {
				switch {
				case ev.Code == CodeCaptureLoss:
					loss++
					if ev.StartTS >= start || ev.Flags&FlagStartArtifact == 0 {
						t.Errorf("CAPTURE_LOSS %s кадры %d–%d не в начале файла", ev.Stream.SvID, ev.StartFrame, ev.EndFrame)
					}
				case ev.Code == CodeSmpCntGap && ev.StartTS < start:
					single = append(single, ev.Stream.SvID)
				}
			}
			total += loss
			sort.Strings(single)
			want := realStartLoss[f] + len(realStartSingle[f])
			if loss != want || fi.Capture.Losses != uint64(loss) { //nolint:gosec // loss ≥ 0
				t.Errorf("CAPTURE_LOSS %d (метрика %d), ожидается %d", loss, fi.Capture.Losses, want)
			}
			if len(single) != 0 {
				t.Errorf("SMPCNT_GAP в начале у %v", single)
			}
			if f == "dump (1).pcap" {
				for _, ev := range eventsByCode(res)[CodeCaptureLoss] {
					if ev.EndFrame < 49 || ev.EndFrame > 56 {
						t.Errorf("CAPTURE_LOSS %s: кадр после разрыва %d, ожидается 49–56", ev.Stream.SvID, ev.EndFrame)
					}
				}
			}
		})
	}
	t.Logf("CAPTURE_LOSS всего %d", total)
}
