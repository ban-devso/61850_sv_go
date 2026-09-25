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
// скрипты не считают (accJitter).
//
// Подтесты, зависящие от уточнений правил п. 6, 8, 9 [PLAN, «Уточнения
// правил»] (φ по участкам, одно явление — одно событие, одиночный разрыв
// в первые 50 мс — CAPTURE_LOSS), написаны по новым правилам и пропускаются
// до их реализации.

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
	// Real — разрывы, не закрытые кадрами не SV: кадр до и после разрыва.
	Real []struct {
		Frames [2]uint64 `json:"frames"`
	} `json:"real"`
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
	// breaks — svgaps.py: кадры разрывов smpCnt (кадр после разрыва).
	breaks map[string]map[uint64]bool
	phase  map[string][]accPhase
	cnt    map[string]*accCnt
	seq    map[string]accSeq
	pairs  []accPair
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
	reGaps     = regexp.MustCompile(`^(.*\.pcap) t=\S+ frame=(\d+) `)
	reGap2     = regexp.MustCompile(`^(.*\.pcap) events=\d+ early\(<50ms\)=(\d+) `)
	rePhase    = regexp.MustCompile(`^\s+(\S+)\s+rate=(\d+) .*median=([\d.]+)us`)
	reCnt      = regexp.MustCompile(`^(.*\.pcap) (\S+) src=\S+ lan=\S+ dup=\[(.*?)\] back=\[(.*?)\] range=(\d+)$`)
	reCntFmt   = regexp.MustCompile(`^(.*\.pcap) формат: lenbad=(\d+) nomis=(\d+) fsize=(\d+)$`)
	reTriple   = regexp.MustCompile(`\((\d+), (\d+), (\d+)\)`)
)

func loadAccRef(t *testing.T) *accRef {
	t.Helper()
	r := &accRef{
		big: map[string]*accBig{}, early: map[string]int{}, breaks: map[string]map[uint64]bool{},
		phase: map[string][]accPhase{},
		cnt:   map[string]*accCnt{}, seq: map[string]accSeq{},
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
	for _, l := range accLines(t, "svgaps.txt") {
		if m := reGaps.FindStringSubmatch(l); m != nil {
			if r.breaks[m[1]] == nil {
				r.breaks[m[1]] = map[uint64]bool{}
			}
			r.breaks[m[1]][uint64(atoi(t, m[2]))] = true //nolint:gosec // номер кадра > 0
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

// accJitter — событий TIME_JITTER (окна агрегации 5 с) по файлам; pyref их
// не считает. dump (1).pcap — задержки кадров 1,03–1,37 мс при 4800/2
// [PLAN, уточнения п. 7]; xun.pcap — задержки 0,93–1,01 мс при 4800/2.
var accJitter = map[string]int{
	"dump (1).pcap": 8,
	"xun.pcap":      8,
}

// accPhaseWant — ожидаемое событие φ по группе.
type accPhaseWant struct {
	sev  Severity
	mult bool
}

// accPhaseVerdicts применяет правило SMPCNT0_PHASE [02, 3.4], [PLAN,
// уточнения п. 6] к медианам φ svphase.py: опорное значение — нижняя
// медиана φ файла, размах — max − min; E — размах > PhaseError
// и |d| > PhaseError/2; W — размах > PhaseWarn и |d| > PhaseWarn/2 или
// |d| не меньше периода отсчёта (с допуском PhasePeriodTol — допуск п. 6 не
// задаёт, это толкование); «кратно периоду» (k ≥ 1, допуск PhasePeriodTol)
// — только флаг. split — симметричный раскол группы
// (E у половины потоков): одно событие на файл.
//
// svphase.py считает медиану по файлу целиком, а п. 6 — по участкам между
// разрывами; сдвиг φ на секундной паузе на дампах доходит до 1,1 мс, и у
// потоков с паузой медиана по файлу смещена. Поэтому вердикт сверяется
// только для файлов без секундных пауз (accPhaseExact).
func accPhaseVerdicts(cfg *Config, ph []accPhase) (out map[string]accPhaseWant, split bool) {
	out = map[string]accPhaseWant{}
	if len(ph) < 2 {
		return out, false
	}
	wrap := func(d float64) float64 { return d - 1e9*math.Round(d/1e9) }
	vals := make([]float64, len(ph))
	for i, p := range ph {
		vals[i] = ph[0].median + wrap(p.median-ph[0].median)
	}
	s := slices.Sorted(slices.Values(vals))
	m, spread := s[(len(s)-1)/2], s[len(s)-1]-s[0]
	perr, pwarn := float64(cfg.PhaseError.Nanoseconds()), float64(cfg.PhaseWarn.Nanoseconds())
	var e int
	for i, p := range ph {
		ad := math.Abs(vals[i] - m)
		period := 1e9 / float64(p.rate)
		k := math.Round(ad / period)
		tol := float64(cfg.PhasePeriodTol.Nanoseconds())
		mult := k >= 1 && math.Abs(ad-k*period) <= tol
		switch {
		case spread > perr && ad > perr/2:
			out[p.svID] = accPhaseWant{Error, mult}
			e++
		case spread > pwarn && ad > pwarn/2, ad >= period-tol:
			out[p.svID] = accPhaseWant{Warning, mult}
		default:
		}
	}
	return out, 2*e == len(ph)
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

	// Разрывы smpCnt в первые 50 мс (svgap2.py early) — все CAPTURE_LOSS (I)
	// со StartArtifact, в том числе одиночные [PLAN, уточнения п. 9];
	// SMPCNT_GAP на дампах нет.
	t.Run("разрывы в начале захвата", func(t *testing.T) {
		t.Skip(skipStart)
		var loss int
		for _, f := range files {
			res := results[f]
			start := res.Files[0].FirstTS + cfg.StartArtifact.Nanoseconds()
			var cl int
			for _, ev := range eventsByCode(res)[CodeCaptureLoss] {
				cl++
				if ev.StartTS >= start || !ev.Flags.Has(FlagStartArtifact) || ev.Severity != Info {
					t.Errorf("%s: CAPTURE_LOSS %s кадры %d–%d не артефакт старта", f, ev.Stream.SvID,
						ev.StartFrame, ev.EndFrame)
				}
			}
			if cl != ref.early[f] {
				t.Errorf("%s: CAPTURE_LOSS %d, по svgap2.py %d", f, cl, ref.early[f])
			}
			if n := res.Counts[CodeSmpCntGap]; n != 0 {
				t.Errorf("%s: SMPCNT_GAP %d", f, n)
			}
			loss += cl
		}
		t.Logf("CAPTURE_LOSS со StartArtifact %d", loss)
	})

	// PRP_SEQ_GAP не выдаётся на кадре, который уже дал событие разрыва
	// [PLAN, уточнения п. 8]: остаются разрывы SeqNr svprp.py seqall, кадр
	// после которых — не разрыв smpCnt по svgaps.py.
	t.Run("PRP_SEQ_GAP без разрыва потока", func(t *testing.T) {
		t.Skip(skipOneEvent)
		for _, f := range files {
			if n, want := results[f].Counts[CodePRPSeqGap], accSeqGaps(ref, f); n != want {
				t.Errorf("%s: PRP_SEQ_GAP %d, ожидается %d", f, n, want)
			}
		}
	})

	t.Run("фаза φ", func(t *testing.T) {
		t.Skip(skipPhase)
		var group, mult int
		var approx int
		for _, f := range files {
			if !accPhaseExact(&cfg, ref, f) {
				approx++
				continue
			}
			want, split := accPhaseVerdicts(&cfg, ref.phase[f])
			evs := eventsByCode(results[f])[CodeSmpCnt0Phase]
			got := map[string]accPhaseWant{}
			for _, ev := range evs {
				// Скачки φ на дампах — только на секундных паузах: атрибут
				// паузы, не событие [PLAN, уточнения п. 6].
				if ev.Flags.Has(FlagPhaseJump) {
					t.Errorf("%s %s: скачок φ", f, ev.Stream.SvID)
					continue
				}
				got[ev.Stream.SvID] = accPhaseWant{ev.Severity, ev.Flags.Has(FlagSamplePeriodMultiple)}
			}
			if split {
				if len(evs) != 1 || evs[0].Severity != Error {
					t.Errorf("%s: две группы MU — ожидается одно событие E, есть %v", f, got)
				}
				group++
				continue
			}
			if !maps.Equal(got, want) {
				t.Errorf("%s: SMPCNT0_PHASE %v, по svphase.py %v", f, got, want)
			}
			for _, w := range want {
				group++
				if w.mult {
					mult++
				}
			}
		}
		// Контрольные точки приёмки: две группы MU на 35 мс (одно событие E
		// на файл) и сдвиг на 2 периода у AMU6 и AMU9 [PLAN, приёмка этапа 2].
		evs := eventsByCode(results["dump (1).pcap"])[CodeSmpCnt0Phase]
		if len(evs) != 1 || evs[0].Severity != Error ||
			math.Abs(math.Abs(float64(evs[0].After-evs[0].Before))/1e6-35) > 1 {
			t.Errorf("dump (1).pcap: %+v; ожидается одно E, ~35 мс", evs)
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
		t.Logf("SMPCNT0_PHASE по группе %d (из них кратно периоду %d); файлов с паузами без эталона φ по участкам %d",
			group, mult, approx)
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

	// Полная сводка кодов по файлам. Коды, число которых меняют уточнения
	// п. 6, 8, 9, сверяются отдельным подтестом.
	pending := []Code{CodeSmpCnt0Phase, CodePRPSeqGap, CodeCaptureLoss, CodeSmpCntGap}
	summary := func(t *testing.T, codes func(Code) bool) {
		t.Helper()
		total := map[Code]uint64{}
		for _, f := range files {
			res := results[f]
			want := accExpectedCounts(&cfg, ref, f)
			for c := Code(1); c < numCodes; c++ {
				if !codes(c) {
					continue
				}
				got := res.Counts[c]
				if c == CodeTimeJitter {
					got = uint64(len(eventsByCode(res)[c]))
				}
				if got != want[c] && want[c] != accUnknown {
					t.Errorf("%s: %s %d, ожидается %d", f, c, got, want[c])
				}
				total[c] += got
			}
		}
		var parts []string
		for c := Code(1); c < numCodes; c++ {
			if total[c] > 0 {
				parts = append(parts, c.String()+" "+strconv.FormatUint(total[c], 10))
			}
		}
		t.Logf("сводка по 71 файлу: %s", strings.Join(parts, ", "))
	}
	t.Run("сводка кодов", func(t *testing.T) {
		summary(t, func(c Code) bool { return !slices.Contains(pending, c) })
	})
	t.Run("сводка кодов по уточнениям п. 6, 8, 9", func(t *testing.T) {
		t.Skip(skipPhase + "; " + skipOneEvent + "; " + skipStart)
		summary(t, func(c Code) bool { return slices.Contains(pending, c) })
	})

	// Объединённый поток пар eth0/eth1: отсчёты в обеих LAN и только в одной
	// LAN в середине захвата — по svprp.py pairs.
	pairs := make([]*Result, len(ref.pairs))
	for i, p := range ref.pairs {
		pairs[i] = runReal(t, cfg, p.Eth0, p.Eth1)
	}
	t.Run("пары eth0/eth1", func(t *testing.T) {
		for i, p := range ref.pairs {
			var n, only uint64
			for j := range pairs[i].Streams {
				if m := &pairs[i].Streams[j]; m.Source.File == CombinedFile {
					n += m.PRP.Pairs
					only += m.PRP.OnlyA + m.PRP.OnlyB
				}
			}
			var want uint64
			for _, o := range p.Only {
				want += uint64(len(o.Middle))
			}
			if n != p.Pairs || only != want {
				t.Errorf("%s: пар %d, только в одной LAN %d; по svprp.py %d, %d", p.Eth0, n, only, p.Pairs, want)
			}
		}
	})
	// PRP_LAN_MISSING с артефактом старта — только в метриках, объединённый
	// поток событий разрывов и φ не даёт [PLAN, уточнения п. 8]: все отсчёты
	// только в одной LAN на дампах — в первые 50 мс файла, событий A+B нет.
	t.Run("пары eth0/eth1: события A+B", func(t *testing.T) {
		t.Skip(skipOneEvent)
		for i, p := range ref.pairs {
			var late int
			for _, o := range p.Only {
				for _, m := range o.Middle {
					if m.TMs >= float64(cfg.StartArtifact.Milliseconds()) {
						late++
					}
				}
			}
			var comb, missing int
			for _, ev := range pairs[i].Events {
				if ev.Source.File == CombinedFile {
					comb++
				}
				if ev.Code == CodePRPLanMissing {
					missing += int(ev.Count)
				}
			}
			if missing != late || comb != late {
				t.Errorf("%s: PRP_LAN_MISSING %d, событий A+B %d; ожидается %d", p.Eth0, missing, comb, late)
			}
		}
	})
}

// accUnknown — число событий кода по эталону не определено.
const accUnknown = ^uint64(0)

// accPhaseExact сообщает, точен ли эталон φ svphase.py (медиана по файлу)
// для правила п. 6 (φ по участкам между разрывами): в файле нет секундных
// пауз, участок один. Для файлов с паузами эталон по участкам pyref пока не
// считает (svphase.py по участкам между паузами svbig.py — открытый вопрос).
func accPhaseExact(cfg *Config, ref *accRef, f string) bool {
	for _, p := range ref.big[f].pauses {
		if p.wholeSecond(cfg) {
			return false
		}
	}
	return true
}

// accSeqGaps — PRP_SEQ_GAP файла по уточнению п. 8: разрывы SeqNr svprp.py
// seqall, кадр после которых — не разрыв smpCnt svgaps.py (иначе разрыв
// SeqNr — атрибут события разрыва потока).
func accSeqGaps(ref *accRef, f string) uint64 {
	var n uint64
	for _, g := range ref.seq[f].Real {
		if !ref.breaks[f][g.Frames[1]] {
			n++
		}
	}
	return n
}

// accExpectedCounts — ожидаемые Counts кодов файла f (TIME_JITTER — число
// событий) по правилам с уточнениями п. 6–9; остальные коды — 0.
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
	w[CodeCaptureLoss] = uint64(ref.early[f]) //nolint:gosec // ≥ 0
	verdicts, split := accPhaseVerdicts(cfg, ref.phase[f])
	w[CodeSmpCnt0Phase] = uint64(len(verdicts))
	if split {
		w[CodeSmpCnt0Phase] = 1
	}
	if !accPhaseExact(cfg, ref, f) {
		w[CodeSmpCnt0Phase] = accUnknown
	}
	w[CodeCaptureTimeBack] = uint64(len(ref.big[f].back))
	if c := ref.cnt[f]; c != nil {
		w[CodeDuplicate] = uint64(len(c.dups))
		w[CodeSmpCntRange] = uint64(c.rng) //nolint:gosec // ≥ 0
		// Шаг smpCnt назад через секундную паузу (2 → 0) — пауза, а не
		// SMPCNT_BACK [02, 3.4]; svcnt.py время не учитывает.
		for _, b := range c.backs {
			if !pauseFrames[accStep{svID: b.svID, frame: b.frame}] {
				w[CodeSmpCntBack]++
			}
		}
		// Проблем формата svcnt.py на дампах не находит [PLAN, приёмка
		// этапа 1]; если найдёт — сверка по кодам потребует разбора.
		w[CodeSVLengthBad] = uint64(c.format) //nolint:gosec // ≥ 0
	}
	w[CodePRPSeqGap] = accSeqGaps(ref, f)
	w[CodeTimeJitter] = uint64(accJitter[f]) //nolint:gosec // ≥ 0
	return w
}
