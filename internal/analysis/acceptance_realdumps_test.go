//go:build realdumps

package analysis

import (
	"bufio"
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Приёмка этапа 2 на реальных дампах [PLAN, «Приёмка этапа 2», п. 2].
// Эталон — вывод tools/pyref (svbig.py, svgap2.py, svgaps.py, svphase2.py,
// svcnt.py, svprp.py, svident.py, svjitter.py) в testdata/golden/real/accept,
// пересчитывается командой
//
//	sh tools/pyref/svaccept.sh
//
// Числа берутся из эталона.
//
// Правила — с уточнениями п. 6–10 [PLAN, «Уточнения правил»]: φ по
// участкам между разрывами, одно явление — одно событие, одиночный разрыв
// в первые 50 мс — CAPTURE_LOSS; P1 группы «PRP» — п. 17, 19: дубль в prp0
// — PRP_DUP_LEAK вместо DUPLICATE, роль файла по имени интерфейса; флаг
// «общая причина» TIME_JITTER [PLAN, этап 5] — по svjitter.py.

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

// accSeg — участок φ потока по svphase2.py: ключ потока «svID src LAN»,
// кадры первого и последнего отсчёта, число отсчётов, φ в мкс.
type accSeg struct {
	stream     string
	start, end uint64
	n          uint64
	phi        float64
}

// accPhaseEv — событие SMPCNT0_PHASE по svphase2.py: серьёзность, кратность
// периоду, интервалов сравнения, φ потока (подгруппы), медиана группы
// и расхождение, мкс.
type accPhaseEv struct {
	sev             Severity
	mult            bool
	count           uint32
	phi, group, dUs float64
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

// accJit — окно TIME_JITTER по svjitter.py: svID, src MAC, кадр начала,
// задержек и общих из них, флаг общей причины.
type accJit struct {
	svID, src     string
	frame         uint64
	count, common int
	flag          bool
}

// accRef — весь эталон приёмки.
type accRef struct {
	big   map[string]*accBig
	early map[string]int // svgap2.py: разрывов smpCnt в первые 50 мс
	// breaks — svgaps.py: кадры разрывов smpCnt (кадр после разрыва).
	breaks map[string]map[uint64]bool
	// segs и phase — svphase2.py: участки φ и события по файлу; ключ
	// события — svID, "" — раскол группы.
	segs  map[string][]accSeg
	phase map[string]map[string]accPhaseEv
	cnt   map[string]*accCnt
	seq   map[string]accSeq
	pairs []accPair
	// quality — svquality.py: датасет, quality и HSR по потокам файла.
	quality map[string][]qualityRefStream
	// ident — svident.py (identity_realdumps_test.go).
	ident map[string]*accIdent
	// jitter — svjitter.py: окна TIME_JITTER по файлам.
	jitter map[string][]accJit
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
	reSeg      = regexp.MustCompile(`^  seg (\S+) (\S+) (\S+) start=(\d+) end=(\d+) n=(\d+) phi=(\S+)$`)
	rePhaseEv  = regexp.MustCompile(
		`^  ev (\S+) sev=([EW]) mult=([01]) split=([01]) count=(\d+) phi=(\S+) group=(\S+) d=(\S+)$`,
	)
	reCnt    = regexp.MustCompile(`^(.*\.pcap) (\S+) src=\S+ lan=\S+ dup=\[(.*?)\] back=\[(.*?)\] range=(\d+)$`)
	reCntFmt = regexp.MustCompile(`^(.*\.pcap) формат: lenbad=(\d+) nomis=(\d+) fsize=(\d+)$`)
	reTriple = regexp.MustCompile(`\((\d+), (\d+), (\d+)\)`)
	reJit    = regexp.MustCompile(`^(\S+) (\S+) lan=\S+ frame=(\d+) count=(\d+) common=(\d+) flag=([01])$`)
)

func loadAccRef(t *testing.T) *accRef {
	t.Helper()
	r := &accRef{
		big: map[string]*accBig{}, early: map[string]int{}, breaks: map[string]map[uint64]bool{},
		segs: map[string][]accSeg{}, phase: map[string]map[string]accPhaseEv{},
		cnt: map[string]*accCnt{}, seq: map[string]accSeq{}, jitter: map[string][]accJit{},
		quality: loadQualityRef(t),
	}
	r.ident = loadAccIdent(t)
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
	for _, l := range accLines(t, "svphase2.txt") {
		if name, ok := strings.CutPrefix(l, "== "); ok {
			cur = name
			r.phase[cur] = map[string]accPhaseEv{}
			continue
		}
		if m := reSeg.FindStringSubmatch(l); m != nil {
			r.segs[cur] = append(r.segs[cur], accSeg{
				stream: m[1] + " " + m[2] + " " + m[3],
				start:  uint64(atoi(t, m[4])), end: uint64(atoi(t, m[5])), n: uint64(atoi(t, m[6])), //nolint:gosec // > 0
				phi: atof(t, m[7]),
			})
		} else if m := rePhaseEv.FindStringSubmatch(l); m != nil {
			id := m[1]
			if m[4] == "1" {
				id = ""
			}
			sev := Warning
			if m[2] == "E" {
				sev = Error
			}
			r.phase[cur][id] = accPhaseEv{
				sev: sev, mult: m[3] == "1", count: uint32(atoi(t, m[5])), //nolint:gosec // мало
				phi: atof(t, m[6]), group: atof(t, m[7]), dUs: atof(t, m[8]),
			}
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
	for _, l := range accLines(t, "svjitter.txt") {
		if name, ok := strings.CutPrefix(l, "== "); ok {
			cur = name
		} else if m := reJit.FindStringSubmatch(l); m != nil {
			r.jitter[cur] = append(r.jitter[cur], accJit{
				svID: m[1], src: m[2], frame: uint64(atoi(t, m[3])), //nolint:gosec // номер кадра > 0
				count: atoi(t, m[4]), common: atoi(t, m[5]), flag: m[6] == "1",
			})
		}
	}
	if len(r.big) != 71 || len(r.phase) != 71 || len(r.pairs) != 23 {
		t.Fatalf("эталон неполон: svbig %d файлов, svphase2 %d, пар %d", len(r.big), len(r.phase), len(r.pairs))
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

// accPhaseTol — допуск сверки φ с svphase2.py, мкс: медиана Go — по
// гистограмме с корзиной 1 мкс (середина корзины), pyref — точная.
const accPhaseTol = 3.0

// accStreamName — ключ потока как в svphase2.py: «svID src LAN».
func accStreamName(m *StreamMetrics) string {
	return m.Key.SvID + " " + net.HardwareAddr(m.Key.Src[:]).String() + " " + m.Source.LAN.String()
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
					// φ до и после паузы — атрибуты паузы [PLAN, уточнения п. 6].
					if !ev.HasPhase {
						t.Errorf("%s %s кадр %d: нет φ до и после паузы", f, ev.Stream.SvID, ev.EndFrame)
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
		for _, f := range files {
			if n, want := results[f].Counts[CodePRPSeqGap], accSeqGaps(ref, f); n != want {
				t.Errorf("%s: PRP_SEQ_GAP %d, ожидается %d", f, n, want)
			}
		}
	})

	// φ по участкам между разрывами и сравнение групп [PLAN, уточнения
	// п. 6] — по svphase2.py: участки каждого потока (кадры, число отсчётов,
	// φ), события по файлу и потоку (серьёзность, кратность, число
	// интервалов, φ потока, группы и расхождение).
	t.Run("фаза φ", func(t *testing.T) {
		var nw, ne, nmult, nsplit, nsegs int
		near := func(a int64, b float64) bool { return math.Abs(float64(a)/1e3-b) <= accPhaseTol }
		cmpSeg := func(a, b accSeg) int {
			if c := strings.Compare(a.stream, b.stream); c != 0 {
				return c
			}
			return int(a.start) - int(b.start) //nolint:gosec // номера кадров малы
		}
		for _, f := range files {
			res := results[f]
			var segs []accSeg
			for i := range res.Streams {
				m := &res.Streams[i]
				for _, sg := range m.Phase.Segments {
					segs = append(segs, accSeg{
						accStreamName(m), sg.StartFrame, sg.EndFrame, sg.Samples,
						float64(sg.Median) / 1e3,
					})
				}
			}
			want := slices.SortedFunc(slices.Values(ref.segs[f]), cmpSeg)
			slices.SortFunc(segs, cmpSeg)
			if len(segs) != len(want) {
				t.Errorf("%s: участков φ %d, по svphase2.py %d", f, len(segs), len(want))
			}
			for i := range min(len(segs), len(want)) {
				g, w := segs[i], want[i]
				if g.stream != w.stream || g.start != w.start || g.end != w.end || g.n != w.n ||
					math.Abs(g.phi-w.phi) > accPhaseTol {
					t.Errorf("%s: участок %+v, по svphase2.py %+v", f, g, w)
				}
			}
			nsegs += len(segs)

			got := map[string]Event{}
			for _, ev := range eventsByCode(res)[CodeSmpCnt0Phase] {
				// Скачки φ на дампах — только на паузах: атрибут паузы, не
				// событие [PLAN, уточнения п. 6].
				if ev.Flags.Has(FlagPhaseJump) {
					t.Errorf("%s %s: скачок φ", f, ev.Stream.SvID)
					continue
				}
				if _, dup := got[ev.Stream.SvID]; dup {
					t.Errorf("%s %s: второе событие φ", f, ev.Stream.SvID)
				}
				got[ev.Stream.SvID] = ev
			}
			if len(got) != len(ref.phase[f]) {
				t.Errorf("%s: SMPCNT0_PHASE у %v, по svphase2.py у %d потоков", f,
					slices.Sorted(maps.Keys(got)), len(ref.phase[f]))
			}
			for id, w := range ref.phase[f] {
				ev, ok := got[id]
				if !ok || ev.Severity != w.sev || ev.Flags.Has(FlagSamplePeriodMultiple) != w.mult ||
					ev.Count != w.count || !near(ev.Before, w.phi) || !near(ev.After, w.group) || !near(ev.Dt, w.dUs) {
					t.Errorf("%s %q: %s %v count %d φ %d группа %d d %d; по svphase2.py %+v", f, id,
						ev.Severity, ev.Flags.Names(), ev.Count, ev.Before, ev.After, ev.Dt, w)
				}
				switch {
				case id == "":
					nsplit++
				case w.sev == Error:
					ne++
				default:
					nw++
				}
				if w.mult {
					nmult++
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
		t.Logf("SMPCNT0_PHASE: W %d, E %d, раскол группы %d (кратно периоду %d); участков φ %d",
			nw, ne, nsplit, nmult, nsegs)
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
			// Дубль в выходе LRE — только PRP_DUP_LEAK [PLAN, уточнения п. 17].
			code := CodeDuplicate
			if isPRP0(f) {
				code = CodePRPDupLeak
			}
			for _, ev := range eventsByCode(results[f])[code] {
				got = append(got, accStep{ev.Stream.SvID, ev.EndFrame, int(ev.After)})
				if !isPRP0(f) {
					t.Errorf("%s: DUPLICATE не в prp0", f)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: %s %v, по svcnt.py %v", f, code, got, want)
			}
			n += len(got)
		}
		// На дампах 2 дубля, оба в prp0 [05, 11.2].
		if n != 2 {
			t.Errorf("PRP_DUP_LEAK %d, ожидается 2", n)
		}
		t.Logf("PRP_DUP_LEAK %d", n)
	})

	t.Run("роль файла", func(t *testing.T) {
		for _, f := range files {
			want := RoleNone
			switch b := filepath.Base(f); {
			case strings.HasPrefix(b, "eth0_"):
				want = RoleLANA
			case strings.HasPrefix(b, "eth1_"):
				want = RoleLANB
			case strings.HasPrefix(b, "prp0_"):
				want = RoleLRE
			}
			if got := results[f].Files[0].Role; got != want {
				t.Errorf("%s: роль %s, ожидается %s", f, got, want)
			}
		}
	})

	// TIME_JITTER — окна агрегации 5 с [02, 3.4]; флаг общей причины
	// [PLAN, этап 5] — по svjitter.py: на xun.pcap у 7 из 8 окон (у AME24
	// задержки свои), на dump (1).pcap задержки совпадают только у пар
	// потоков — флага нет.
	t.Run("TIME_JITTER", func(t *testing.T) {
		var nf int
		for _, f := range files {
			var got []accJit
			var common uint64
			for _, ev := range eventsByCode(results[f])[CodeTimeJitter] {
				got = append(got, accJit{
					svID: ev.Stream.SvID, src: net.HardwareAddr(ev.Stream.Src[:]).String(),
					frame: ev.StartFrame, count: int(ev.Count), flag: ev.Flags.Has(FlagCommonCause),
				})
				if ev.Flags.Has(FlagCommonCause) {
					nf++
				}
			}
			var wantCommon uint64
			want := slices.Clone(ref.jitter[f])
			for i := range want {
				wantCommon += uint64(want[i].common) //nolint:gosec // ≥ 0
				want[i].common = 0
			}
			for i := range results[f].Streams {
				common += results[f].Streams[i].Timing.JitterCommon
			}
			sortJit := func(a, b accJit) int { return cmp.Compare(a.frame, b.frame) }
			slices.SortFunc(got, sortJit)
			slices.SortFunc(want, sortJit)
			if !slices.Equal(got, want) || common != wantCommon || len(got) > 10 {
				t.Errorf("%s: TIME_JITTER %v, общих %d; по svjitter.py %v, общих %d", f, got, common, want, wantCommon)
			}
		}
		if nf != 7 {
			t.Errorf("TIME_JITTER с общей причиной %d, ожидается 7", nf)
		}
	})

	// Полная сводка событий по кодам по каждому файлу — таблица ожиданий
	// accExpectedCounts, выведенная из эталонов pyref.
	t.Run("сводка кодов", func(t *testing.T) {
		var total [NumCodes]uint64
		for _, f := range files {
			got := accCounts(results[f])
			if want := accExpectedCounts(&cfg, ref, f); got != want {
				t.Errorf("%s: %s, ожидается %s", f, accCountsString(&got), accCountsString(&want))
			}
			for c := range got {
				total[c] += got[c]
			}
			t.Logf("%s: %s", f, accCountsString(&got))
		}
		t.Logf("сводка по 71 файлу: %s", accCountsString(&total))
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

	// Сводка кодов пар eth0/eth1 и троек eth0/eth1/prp0 одного захвата:
	// объединённый поток событий не даёт (на дампах нет PRP_LAN_MISSING вне
	// первых 50 мс), остальные группы ведутся по файлам — сводка равна сумме
	// ожиданий по файлам.
	t.Run("пары и тройки: сводка кодов", func(t *testing.T) {
		check := func(res *Result, paths ...string) [NumCodes]uint64 {
			var want [NumCodes]uint64
			for _, f := range paths {
				w := accExpectedCounts(&cfg, ref, f)
				for c := range w {
					want[c] += w[c]
				}
			}
			got := accCounts(res)
			if got != want {
				t.Errorf("%v: %s, ожидается %s", paths, accCountsString(&got), accCountsString(&want))
			}
			return got
		}
		var pairTotal, tripleTotal [NumCodes]uint64
		var triples int
		for i, p := range ref.pairs {
			got := check(pairs[i], p.Eth0, p.Eth1)
			for c := range got {
				pairTotal[c] += got[c]
			}
			prp0 := strings.Replace(p.Eth0, "eth0_", "prp0_", 1)
			if _, ok := ref.big[prp0]; !ok {
				continue
			}
			triples++
			got = check(runReal(t, cfg, p.Eth0, p.Eth1, prp0), p.Eth0, p.Eth1, prp0)
			for c := range got {
				tripleTotal[c] += got[c]
			}
		}
		// Пар eth0/eth1 с prp0 того же захвата на дампах 22.
		if triples != 22 {
			t.Errorf("троек %d, ожидается 22", triples)
		}
		t.Logf("сводка по %d парам: %s", len(ref.pairs), accCountsString(&pairTotal))
		t.Logf("сводка по %d тройкам: %s", triples, accCountsString(&tripleTotal))
	})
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
	w[CodeSmpCnt0Phase] = uint64(len(ref.phase[f]))
	w[CodeCaptureTimeBack] = uint64(len(ref.big[f].back))
	if c := ref.cnt[f]; c != nil {
		// Дубль в выходе LRE — PRP_DUP_LEAK [PLAN, уточнения п. 17].
		if isPRP0(f) {
			w[CodePRPDupLeak] = uint64(len(c.dups))
		} else {
			w[CodeDuplicate] = uint64(len(c.dups))
		}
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
	w[CodeTimeJitter] = uint64(len(ref.jitter[f]))
	// Датасет, quality и HSR (svquality.py): QUALITY — переходы по каналам.
	for _, s := range ref.quality[f] {
		for _, n := range s.QualityEvents {
			w[CodeQuality] += n
		}
		w[CodeDatasetSizeChange] += s.SizeChanges
		w[CodeHSRLSDUBad] += s.HSRBad
	}
	addIdentCounts(&w, ref.ident[f])
	return w
}

// accCounts — Counts результата, TIME_JITTER — числом событий (окон
// агрегации), как в accExpectedCounts.
func accCounts(res *Result) [NumCodes]uint64 {
	c := res.Counts
	c[CodeTimeJitter] = uint64(len(eventsByCode(res)[CodeTimeJitter]))
	return c
}

// accCountsString — ненулевые счётчики кодов: «CODE n, …».
func accCountsString(c *[NumCodes]uint64) string {
	var parts []string
	for k := Code(1); k < numCodes; k++ {
		if c[k] > 0 {
			parts = append(parts, k.String()+" "+strconv.FormatUint(c[k], 10))
		}
	}
	if len(parts) == 0 {
		return "нет событий"
	}
	return strings.Join(parts, ", ")
}
