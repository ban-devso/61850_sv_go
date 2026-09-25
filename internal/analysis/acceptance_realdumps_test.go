//go:build realdumps

package analysis

import (
	"bufio"
	"encoding/json"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Приёмка этапа 2 на реальных дампах [PLAN, «Приёмка этапа 2», п. 2].
// Эталон — вывод tools/pyref (svbig.py, svgap2.py, svphase.py, svcnt.py,
// svprp.py) в testdata/golden/real/accept, пересчитывается командой
//
//	sh tools/pyref/svaccept.sh
//
// Числа берутся из эталона; явно в тесте перечислено только то, чего
// скрипты не считают (см. accStartGaps, accPhaseJumps, accJitter).

const acceptDir = goldenDir + "/accept"

// accPause — пауза потока по svbig.py: svID, номер кадра после паузы,
// dt в мс, smpCnt до и после.
type accPause struct {
	svID          string
	frame         uint64
	dtMs          float64
	before, after int
}

// accBig — вывод svbig.py по файлу: паузы потоков > 2 мс и кадры
// с меткой времени назад.
type accBig struct {
	pauses []accPause
	back   []uint64
}

// accPhase — φ потока по svphase.py: частота (max smpCnt + 1) и медиана, нс.
type accPhase struct {
	svID   string
	rate   int
	median float64
}

// accCnt — вывод svcnt.py по файлу: дубли и шаги назад (номер кадра,
// smpCnt), выход smpCnt за частоту и проблемы формата.
type accCnt struct {
	dups, backs []accStep
	rng         int
	format      int
}

type accStep struct {
	svID  string
	frame uint64
	cnt   int
}

// accSeq — svprp.py seqall: разрывов SeqNr, пропущено, в первые 50 мс.
type accSeq struct {
	File    string `json:"file"`
	Gaps    int    `json:"gaps"`
	Lost    int    `json:"lost"`
	Start50 int    `json:"start50"`
}

// accPair — svprp.py pairs: пара eth0/eth1, отсчёты в обеих LAN и только
// в одной LAN в середине захвата (с временем от начала файла без отсчёта).
type accPair struct {
	Eth0  string `json:"eth0"`
	Eth1  string `json:"eth1"`
	Pairs uint64 `json:"pairs"`
	Only  map[string]struct {
		Middle []struct {
			SvID string  `json:"svid"`
			TMs  float64 `json:"t_ms"`
		} `json:"middle_list"`
	} `json:"only"`
}

// accRef — весь эталон приёмки.
type accRef struct {
	big   map[string]*accBig
	early map[string]int // svgap2.py: разрывов smpCnt в первые 50 мс
	phase map[string][]accPhase
	cnt   map[string]*accCnt
	seq   map[string]accSeq
	pairs []accPair
}

// accLines читает строки файла эталона.
func accLines(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(acceptDir, name))
	if err != nil {
		t.Fatalf("эталон %s: %v (пересчитать: sh tools/pyref/svaccept.sh)", name, err)
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	v, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func atof(t *testing.T, s string) float64 {
	t.Helper()
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var (
	reBigPause = regexp.MustCompile(`^\s+(\S+) frame=(\d+) dt=([\d.]+)ms smpCnt (\d+) -> (\d+)$`)
	reBigBack  = regexp.MustCompile(`^\s+TIME BACKWARDS at frame (\d+)$`)
	reGap2     = regexp.MustCompile(`^(.*\.pcap) events=\d+ early\(<50ms\)=(\d+) `)
	rePhase    = regexp.MustCompile(`^\s+(\S+)\s+rate=(\d+) .*median=([\d.]+)us`)
	reCnt      = regexp.MustCompile(`^(.*\.pcap) (\S+) src=\S+ lan=\S+ dup=\[(.*?)\] back=\[(.*?)\] range=(\d+)$`)
	reCntFmt   = regexp.MustCompile(`^(.*\.pcap) формат: lenbad=(\d+) nomis=(\d+) fsize=(\d+)$`)
	reTriple   = regexp.MustCompile(`\((\d+), (\d+), (\d+)\)`)
)

func loadAccRef(t *testing.T) *accRef {
	t.Helper()
	r := &accRef{
		big: map[string]*accBig{}, early: map[string]int{}, phase: map[string][]accPhase{},
		cnt: map[string]*accCnt{}, seq: map[string]accSeq{},
	}
	var cur string
	for _, l := range accLines(t, "svbig.txt") {
		if name, ok := strings.CutPrefix(l, "== "); ok {
			cur = name
			r.big[cur] = &accBig{}
			continue
		}
		if m := reBigPause.FindStringSubmatch(l); m != nil {
			r.big[cur].pauses = append(r.big[cur].pauses, accPause{
				svID: m[1], frame: uint64(atoi(t, m[2])), dtMs: atof(t, m[3]), //nolint:gosec // номер кадра > 0
				before: atoi(t, m[4]), after: atoi(t, m[5]),
			})
		} else if m := reBigBack.FindStringSubmatch(l); m != nil {
			r.big[cur].back = append(r.big[cur].back, uint64(atoi(t, m[1]))) //nolint:gosec // номер кадра > 0
		}
	}
	for _, l := range accLines(t, "svgap2.txt") {
		if m := reGap2.FindStringSubmatch(l); m != nil {
			r.early[m[1]] = atoi(t, m[2])
		}
	}
	for _, l := range accLines(t, "svphase.txt") {
		if name, ok := strings.CutPrefix(l, "== "); ok {
			cur = name
			continue
		}
		if m := rePhase.FindStringSubmatch(l); m != nil {
			r.phase[cur] = append(r.phase[cur], accPhase{m[1], atoi(t, m[2]), atof(t, m[3]) * 1e3})
		}
	}
	cntOf := func(f string) *accCnt {
		if r.cnt[f] == nil {
			r.cnt[f] = &accCnt{}
		}
		return r.cnt[f]
	}
	steps := func(svID, s string) []accStep {
		ms := reTriple.FindAllStringSubmatch(s, -1)
		out := make([]accStep, 0, len(ms))
		for _, m := range ms {
			// dup: (кадр, smpCnt, dt мкс); back: (кадр, smpCnt до, после).
			out = append(out, accStep{svID, uint64(atoi(t, m[1])), atoi(t, m[2])}) //nolint:gosec // номер кадра > 0
		}
		return out
	}
	for _, l := range accLines(t, "svcnt.txt") {
		if m := reCnt.FindStringSubmatch(l); m != nil {
			c := cntOf(m[1])
			c.dups = append(c.dups, steps(m[2], m[3])...)
			c.backs = append(c.backs, steps(m[2], m[4])...)
			c.rng += atoi(t, m[5])
		} else if m := reCntFmt.FindStringSubmatch(l); m != nil {
			cntOf(m[1]).format += atoi(t, m[2]) + atoi(t, m[3]) + atoi(t, m[4])
		}
	}
	for _, l := range accLines(t, "svprp_seqall.jsonl") {
		var s accSeq
		if err := json.Unmarshal([]byte(l), &s); err != nil {
			t.Fatal(err)
		}
		r.seq[s.File] = s
	}
	for _, l := range accLines(t, "svprp_pairs.jsonl") {
		var p accPair
		if err := json.Unmarshal([]byte(l), &p); err != nil {
			t.Fatal(err)
		}
		r.pairs = append(r.pairs, p)
	}
	if len(r.big) != 71 || len(r.phase) != 71 || len(r.pairs) != 23 {
		t.Fatalf("эталон неполон: svbig %d файлов, svphase %d, пар %d", len(r.big), len(r.phase), len(r.pairs))
	}
	return r
}

// wholeSecond — пауза svbig.py в целые секунды: |dt − N с| < WholeSecondTol
// [02, 3.4 WHOLE_SECOND_SKIP]. На дампах все такие паузы — 1000,2–1000,8 мс.
func (p *accPause) wholeSecond(cfg *Config) bool {
	tol := float64(cfg.WholeSecondTol.Nanoseconds()) / 1e6
	n := math.Round(p.dtMs / 1000)
	return n >= 1 && math.Abs(p.dtMs-n*1000) < tol
}

// isPRP0 — файл выхода LRE без RCT; eth0/eth1 — LAN A/B с RCT [05, 11.1].
func isPRP0(f string) bool { return strings.HasPrefix(filepath.Base(f), "prp0") }

func isEth(f string) bool {
	b := filepath.Base(f)
	return strings.HasPrefix(b, "eth0") || strings.HasPrefix(b, "eth1")
}

// Явные ожидания (того, чего pyref не считает).
var (
	// accStartGaps — разрывы smpCnt в первые 50 мс (svgap2.py early) у одного
	// или двух потоков из 9–10: доля потоков < 50 %, это не CAPTURE_LOSS,
	// а SMPCNT_GAP [02, 3.4]. Остальные разрывы early — CAPTURE_LOSS.
	accStartGaps = map[string][]string{
		"dumps/eth0_dump_23_36_27_29-10-2022.pcap": {"AMU8"},
		"dumps/eth1_dump_23_37_49_29-10-2022.pcap": {"AMU10"},
		"dumps/eth1_dump_23_38_21_29-10-2022.pcap": {"AMU10", "AMU2"},
		"dumps/eth1_dump_23_54_34_29-10-2022.pcap": {"AMU10"},
		"xun.pcap": {"AME20"},
	}
	// accPhaseJumps — скачки φ (SMPCNT0_PHASE W, FlagPhaseJump): AMU3
	// захвата 23_54_13 после секундной паузы со smpCnt 3 → 0 (svbig.py:
	// dt 1000,357 мс, счётчик отстал на 4 отсчёта — φ сдвинулась на 1,107 мс).
	// Такая же пауза AMU6 — меньше чем за 1 с до конца файла: учтённого окна
	// после скачка нет, события нет.
	accPhaseJumps = map[string][]string{
		"dumps/eth0_dump_23_54_13_29-10-2022.pcap": {"AMU3"},
		"dumps/eth1_dump_23_54_13_29-10-2022.pcap": {"AMU3"},
		"dumps/prp0_dump_23_54_13_29-10-2022.pcap": {"AMU3"},
	}
	// accJitter — событий TIME_JITTER (окна агрегации 5 с) по файлам.
	// dump (1).pcap — задержки кадров 1,03–1,37 мс при 4800/2 [PLAN,
	// уточнения п. 7]; xun.pcap — задержки 0,93–1,01 мс при 4800/2.
	accJitter = map[string]int{
		"dump (1).pcap": 8,
		"xun.pcap":      8,
	}
)

// accPhaseWant — ожидаемое событие φ по группе.
type accPhaseWant struct {
	sev  Severity
	mult bool
}

// accPhaseVerdicts применяет правило SMPCNT0_PHASE [02, 3.4], [PLAN,
// уточнения п. 4] к медианам φ svphase.py: опорное значение — нижняя
// медиана φ файла, размах — max − min; E — размах > PhaseError
// и |d| > PhaseError/2; W — размах > PhaseWarn и |d| > PhaseWarn/2 или
// |d| кратно периоду отсчёта (k ≥ 1, допуск PhasePeriodTol).
func accPhaseVerdicts(cfg *Config, ph []accPhase) map[string]accPhaseWant {
	out := map[string]accPhaseWant{}
	if len(ph) < 2 {
		return out
	}
	wrap := func(d float64) float64 { return d - 1e9*math.Round(d/1e9) }
	vals := make([]float64, len(ph))
	for i, p := range ph {
		vals[i] = ph[0].median + wrap(p.median-ph[0].median)
	}
	s := slices.Sorted(slices.Values(vals))
	m, spread := s[(len(s)-1)/2], s[len(s)-1]-s[0]
	perr, pwarn := float64(cfg.PhaseError.Nanoseconds()), float64(cfg.PhaseWarn.Nanoseconds())
	for i, p := range ph {
		ad := math.Abs(vals[i] - m)
		period := 1e9 / float64(p.rate)
		k := math.Round(ad / period)
		mult := k >= 1 && math.Abs(ad-k*period) <= float64(cfg.PhasePeriodTol.Nanoseconds())
		switch {
		case spread > perr && ad > perr/2:
			out[p.svID] = accPhaseWant{Error, mult}
		case spread > pwarn && ad > pwarn/2, mult:
			out[p.svID] = accPhaseWant{Warning, mult}
		default:
		}
	}
	return out
}

func TestRealDumpsAcceptance(t *testing.T) {
	ref := loadAccRef(t)
	cfg := DefaultConfig()
	files := realFiles(t)
	results := make(map[string]*Result, len(files))
	for _, f := range files {
		results[f] = runReal(t, cfg, f)
	}

	t.Run("секундные паузы", func(t *testing.T) {
		var total, pp, wss int
		for _, f := range files {
			type key struct {
				code  Code
				svID  string
				frame uint64
			}
			var want, got []key
			for _, p := range ref.big[f].pauses {
				if !p.wholeSecond(&cfg) {
					continue
				}
				if p.dtMs < 1000.2 || p.dtMs > 1000.8 {
					t.Errorf("%s %s: пауза %.3f мс вне 1000,2–1000,8 мс", f, p.svID, p.dtMs)
				}
				code := CodeWholeSecondSkip
				if isEth(f) {
					code = CodePublisherPause
				}
				want = append(want, key{code, p.svID, p.frame})
			}
			for _, ev := range results[f].Events {
				if ev.Code == CodeWholeSecondSkip || ev.Code == CodePublisherPause {
					got = append(got, key{ev.Code, ev.Stream.SvID, ev.EndFrame})
					if ev.Seconds != 1 || ev.Count != 1 {
						t.Errorf("%s %s кадр %d: N %d, Count %d", f, ev.Stream.SvID, ev.EndFrame, ev.Seconds, ev.Count)
					}
					if ev.Code == CodePublisherPause {
						pp++
					} else {
						wss++
					}
				}
			}
			cmp := func(a, b key) int {
				return strings.Compare(a.svID+strconv.FormatUint(a.frame, 10), b.svID+strconv.FormatUint(b.frame, 10))
			}
			slices.SortFunc(want, cmp)
			slices.SortFunc(got, cmp)
			if !slices.Equal(got, want) {
				t.Errorf("%s: паузы %v, эталон %v", f, got, want)
			}
			total += len(want)
		}
		t.Logf("секундных пауз по svbig.py %d: PUBLISHER_PAUSE %d, WHOLE_SECOND_SKIP %d", total, pp, wss)
	})

	t.Run("разрывы в начале захвата", func(t *testing.T) {
		var loss, gaps int
		for _, f := range files {
			res := results[f]
			start := res.Files[0].FirstTS + cfg.StartArtifact.Nanoseconds()
			var cl int
			var single []string
			for _, ev := range res.Events {
				switch ev.Code {
				case CodeCaptureLoss:
					cl++
					if ev.StartTS >= start || ev.Flags&FlagStartArtifact == 0 || ev.Severity != Info {
						t.Errorf("%s: CAPTURE_LOSS %s кадры %d–%d не артефакт старта", f, ev.Stream.SvID,
							ev.StartFrame, ev.EndFrame)
					}
				case CodeSmpCntGap:
					single = append(single, ev.Stream.SvID)
					if ev.StartTS >= start {
						t.Errorf("%s: SMPCNT_GAP %s не в начале файла", f, ev.Stream.SvID)
					}
				default:
				}
			}
			slices.Sort(single)
			if !slices.Equal(single, accStartGaps[f]) {
				t.Errorf("%s: SMPCNT_GAP у %v, ожидается %v", f, single, accStartGaps[f])
			}
			if want := ref.early[f] - len(accStartGaps[f]); cl != want {
				t.Errorf("%s: CAPTURE_LOSS %d, по svgap2.py %d (early %d − одиночные %d)",
					f, cl, want, ref.early[f], len(accStartGaps[f]))
			}
			loss += cl
			gaps += len(single)
		}
		t.Logf("CAPTURE_LOSS со StartArtifact %d, одиночных SMPCNT_GAP %d", loss, gaps)
	})

	t.Run("фаза φ", func(t *testing.T) {
		var group, mult, jumps int
		for _, f := range files {
			want := accPhaseVerdicts(&cfg, ref.phase[f])
			got := map[string]accPhaseWant{}
			var jumped []string
			for _, ev := range eventsByCode(results[f])[CodeSmpCnt0Phase] {
				if ev.Flags.Has(FlagPhaseJump) {
					jumped = append(jumped, ev.Stream.SvID)
					checkJump(t, &cfg, f, &ev, ref.big[f])
					continue
				}
				if _, dup := got[ev.Stream.SvID]; dup {
					t.Errorf("%s %s: второе событие φ", f, ev.Stream.SvID)
				}
				got[ev.Stream.SvID] = accPhaseWant{ev.Severity, ev.Flags.Has(FlagSamplePeriodMultiple)}
			}
			if !maps.Equal(got, want) {
				t.Errorf("%s: SMPCNT0_PHASE %v, по svphase.py %v", f, got, want)
			}
			slices.Sort(jumped)
			if !slices.Equal(jumped, accPhaseJumps[f]) {
				t.Errorf("%s: скачки φ у %v, ожидаются %v", f, jumped, accPhaseJumps[f])
			}
			for _, w := range want {
				group++
				if w.mult {
					mult++
				}
			}
			jumps += len(jumped)
		}
		// Контрольные точки приёмки: две группы MU на 35 мс и сдвиг на 2
		// периода у AMU6 и AMU9 [PLAN, приёмка этапа 2].
		e := phaseEvents(results["dump (1).pcap"])
		for _, id := range []string{"AME1", "AME2", "AME3", "AME4"} {
			d := math.Abs(float64(e[id].After-e[id].Before)) / 1e6
			if e[id].Severity != Error || d < 34 || d > 36 {
				t.Errorf("dump (1).pcap %s: %s, расхождение %.2f мс; ожидается E, ~35 мс", id, e[id].Severity, d)
			}
		}
		for _, pfx := range []string{"eth0", "eth1", "prp0"} {
			e := phaseEvents(results["dumps/"+pfx+"_dump_23_36_29_29-10-2022.pcap"])
			for _, id := range []string{"AMU6", "AMU9"} {
				d := math.Abs(float64(e[id].After-e[id].Before)) / 1e3
				if e[id].Severity != Warning || !e[id].Flags.Has(FlagSamplePeriodMultiple) || d < 480 || d > 520 {
					t.Errorf("%s 23_36_29 %s: %s %v, %.1f мкс; ожидается W кратно, ~500 мкс", pfx, id,
						e[id].Severity, e[id].Flags.Names(), d)
				}
			}
		}
		t.Logf("SMPCNT0_PHASE по группе %d (из них кратно периоду %d), скачков %d", group, mult, jumps)
	})

	t.Run("метки времени назад", func(t *testing.T) {
		var withBack int
		for _, f := range files {
			var got []uint64
			for _, ev := range eventsByCode(results[f])[CodeCaptureTimeBack] {
				got = append(got, ev.StartFrame)
			}
			if !slices.Equal(got, ref.big[f].back) {
				t.Errorf("%s: CAPTURE_TIME_BACK на кадрах %v, по svbig.py %v", f, got, ref.big[f].back)
			}
			if len(got) > 0 {
				withBack++
			}
		}
		if withBack != 2 {
			t.Errorf("файлов с CAPTURE_TIME_BACK %d, ожидается 2", withBack)
		}
	})

	t.Run("дубли", func(t *testing.T) {
		var n int
		for _, f := range files {
			var want, got []accStep
			if c := ref.cnt[f]; c != nil {
				want = c.dups
			}
			for _, ev := range eventsByCode(results[f])[CodeDuplicate] {
				got = append(got, accStep{ev.Stream.SvID, ev.EndFrame, int(ev.After)})
				if !isPRP0(f) {
					t.Errorf("%s: DUPLICATE не в prp0", f)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: DUPLICATE %v, по svcnt.py %v", f, got, want)
			}
			n += len(got)
		}
		t.Logf("DUPLICATE %d", n)
	})

	t.Run("TIME_JITTER", func(t *testing.T) {
		for _, f := range files {
			n := len(eventsByCode(results[f])[CodeTimeJitter])
			if n > 10 || n != accJitter[f] {
				t.Errorf("%s: TIME_JITTER %d событий, ожидается %d (≤ 10)", f, n, accJitter[f])
			}
		}
	})

	t.Run("сводка кодов", func(t *testing.T) {
		total := map[Code]uint64{}
		for _, f := range files {
			res := results[f]
			want := accExpectedCounts(&cfg, ref, f)
			for c := Code(1); c < numCodes; c++ {
				got := res.Counts[c]
				if c == CodeTimeJitter {
					got = uint64(len(eventsByCode(res)[c]))
				}
				if got != want[c] {
					t.Errorf("%s: %s %d, ожидается %d", f, c, got, want[c])
				}
				total[c] += got
			}
			// PRP_SEQ_GAP в первые 50 мс — I с пометкой артефакта старта.
			var start int
			for _, ev := range eventsByCode(res)[CodePRPSeqGap] {
				if ev.Flags.Has(FlagStartArtifact) && ev.Severity == Info {
					start += int(ev.Count)
				}
			}
			if start != ref.seq[f].Start50 {
				t.Errorf("%s: PRP_SEQ_GAP артефактов старта %d, по svprp.py %d", f, start, ref.seq[f].Start50)
			}
		}
		var parts []string
		for c := Code(1); c < numCodes; c++ {
			if total[c] > 0 {
				parts = append(parts, c.String()+" "+strconv.FormatUint(total[c], 10))
			}
		}
		t.Logf("сводка по 71 файлу: %s", strings.Join(parts, ", "))
	})

	t.Run("пары eth0/eth1", func(t *testing.T) {
		for _, p := range ref.pairs {
			res := runReal(t, cfg, p.Eth0, p.Eth1)
			var pairs uint64
			for i := range res.Streams {
				if m := &res.Streams[i]; m.Source.File == CombinedFile {
					pairs += m.PRP.Pairs
				}
			}
			var want, start uint64
			for _, o := range p.Only {
				for _, m := range o.Middle {
					want++
					if m.TMs < float64(cfg.StartArtifact.Milliseconds()) {
						start++
					}
				}
			}
			var got, gotStart uint64
			for _, ev := range eventsByCode(res)[CodePRPLanMissing] {
				got += uint64(ev.Count)
				if ev.Flags.Has(FlagStartArtifact) && ev.Severity == Info {
					gotStart += uint64(ev.Count)
				}
			}
			if pairs != p.Pairs || got != want || gotStart != start {
				t.Errorf("%s: пар %d, PRP_LAN_MISSING %d (артефакт старта %d); по svprp.py %d, %d (%d)",
					p.Eth0, pairs, got, gotStart, p.Pairs, want, start)
			}
		}
	})
}

// checkJump сверяет скачок φ с паузой svbig.py того же потока: сдвиг φ
// через паузу — dt минус время отсчётов, пройденных smpCnt (по модулю
// частоты), без целых секунд.
func checkJump(t *testing.T, cfg *Config, f string, ev *Event, big *accBig) {
	t.Helper()
	const rate = 4000 // AMU* [05, 11.1]
	for _, p := range big.pauses {
		if p.svID != ev.Stream.SvID || !p.wholeSecond(cfg) {
			continue
		}
		steps := float64(((p.after-p.before)%rate+rate)%rate) * 1000 / rate
		shift := p.dtMs - steps
		shift -= 1000 * math.Round(shift/1000)
		d := math.Abs(float64(ev.After-ev.Before)) / 1e6
		if math.Abs(d-shift) > 0.05 {
			t.Errorf("%s %s: скачок φ %.3f мс, по svbig.py %.3f мс", f, ev.Stream.SvID, d, shift)
		}
		return
	}
	t.Errorf("%s %s: скачок φ без секундной паузы в svbig.py", f, ev.Stream.SvID)
}

// accExpectedCounts — ожидаемые Counts кодов файла f (TIME_JITTER — число
// событий): всё из эталона, кроме явных таблиц выше; остальные коды — 0.
func accExpectedCounts(cfg *Config, ref *accRef, f string) [NumCodes]uint64 {
	var w [NumCodes]uint64
	pauseFrames := map[accStep]bool{}
	for _, p := range ref.big[f].pauses {
		if p.wholeSecond(cfg) {
			if isEth(f) {
				w[CodePublisherPause]++
			} else {
				w[CodeWholeSecondSkip]++
			}
			pauseFrames[accStep{svID: p.svID, frame: p.frame}] = true
		}
	}
	w[CodeCaptureLoss] = uint64(ref.early[f] - len(accStartGaps[f])) //nolint:gosec // ≥ 0
	w[CodeSmpCntGap] = uint64(len(accStartGaps[f]))
	w[CodeSmpCnt0Phase] = uint64(len(accPhaseVerdicts(cfg, ref.phase[f])) + len(accPhaseJumps[f]))
	w[CodeCaptureTimeBack] = uint64(len(ref.big[f].back))
	if c := ref.cnt[f]; c != nil {
		w[CodeDuplicate] = uint64(len(c.dups))
		w[CodeSmpCntRange] = uint64(c.rng) //nolint:gosec // ≥ 0
		// Шаг smpCnt назад через секундную паузу (2 → 0) — пауза, а не
		// SMPCNT_BACK [02, 3.4]; svcnt.py время не учитывает.
		for _, b := range c.backs {
			b.cnt = 0
			if !pauseFrames[accStep{svID: b.svID, frame: b.frame}] { // cnt не сравнивается
				w[CodeSmpCntBack]++
			}
		}
		// Проблемы формата на дампах svcnt.py не находит; если найдёт —
		// сверка по кодам потребует разбора [PLAN, приёмка этапа 1].
		w[CodeSVLengthBad] = uint64(c.format) //nolint:gosec // ≥ 0
	}
	w[CodePRPSeqGap] = uint64(ref.seq[f].Gaps) //nolint:gosec // ≥ 0
	w[CodeTimeJitter] = uint64(accJitter[f])   //nolint:gosec // ≥ 0
	return w
}
