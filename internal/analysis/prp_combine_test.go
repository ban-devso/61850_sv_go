package analysis

import (
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Объединённый поток A+B [02, 3.2]: дедупликация по (smpCnt, SeqNr),
// PRP_LAN_MISSING [02, 3.4].

var combSrc = Source{CombinedFile, LANAB}

// combSteps возвращает число кадров объединённого потока svID и число
// переходов с шагом smpCnt ≠ 1 (дубли, пропуски, шаг назад).
func combSteps(log spyLog, svID string) (frames, bad int) {
	for _, f := range log[spyKey(svID, combSrc)] {
		frames++
		if f.hasPrev && f.tr.CntStep != 1 {
			bad++
		}
	}
	return frames, bad
}

// runSpy прогоняет файлы с наблюдателем dispatch.
func runSpy(t *testing.T, cfg Config, files ...[]svtest.Packet) (*Result, spyLog) {
	t.Helper()
	e := newTestEngine(cfg, defaultNames(len(files)))
	log := attachSpy(e)
	feedFiles(t, e, files...)
	return e.Finish(), log
}

// pairFiles раскладывает поток с обеими LAN на eth0 и eth1.
func pairFiles(pkts []svtest.Packet) [][]svtest.Packet {
	eth0, eth1, _ := svtest.SplitPRP(pkts)
	return [][]svtest.Packet{eth0, eth1}
}

// skewed — поток StreamLE AMU1 с задержкой копии LAN B.
func skewed(frames int, skew time.Duration) svtest.StreamConfig {
	c := svtest.StreamLE("AMU1", frames)
	c.PRP.LanSkew = skew
	return c
}

func TestPRPCombinedClean(t *testing.T) {
	two := func() []svtest.Packet {
		a := svtest.Generate(svtest.StreamLE("AME7", 3000))
		b := svtest.Generate(svtest.StreamLE("AME8", 3000))
		return renumberSeq(svtest.Mix(a, b), 100)
	}
	jit := svtest.StreamLE("AMU1", 6000)
	jit.Jitter, jit.Seed = 40*time.Microsecond, 3
	// lead — отсчётов, пришедших до первой копии второй LAN: они есть
	// в обеих LAN (пары), но в объединённый поток не идут — он начинается
	// с появлением второй LAN (кадры до этого не копируются).
	tests := []struct {
		name  string
		files [][]svtest.Packet
		svIDs []string
		n     uint64 // отсчётов на svID
		lead  uint64
	}{
		{"eth0 + eth1", pairFiles(svtest.Generate(svtest.StreamLE("AMU1", 6000))), []string{"AMU1"}, 6000, 1},
		{"обе LAN в одном файле", [][]svtest.Packet{svtest.Generate(svtest.StreamLE("AMU1", 6000))}, []string{"AMU1"}, 6000, 1},
		{"LAN B позже на 100 мкс", pairFiles(svtest.Generate(skewed(6000, 100*time.Microsecond))), []string{"AMU1"}, 6000, 1},
		// A0…A8 (0…2000 мкс) приходят не позже B0 (2000 мкс).
		{"LAN B позже на 2 мс", pairFiles(svtest.Generate(skewed(6000, 2*time.Millisecond))), []string{"AMU1"}, 6000, 9},
		{"джиттер ±40 мкс", pairFiles(svtest.Generate(jit)), []string{"AMU1"}, 6000, 1},
		{"два svID одного MAC", pairFiles(two()), []string{"AME7", "AME8"}, 3000, 1},
		{"два svID одного MAC в одном файле", [][]svtest.Packet{two()}, []string{"AME7", "AME8"}, 3000, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, log := runSpy(t, DefaultConfig(), tt.files...)
			wantCodes(t, res)
			for _, sv := range tt.svIDs {
				m := mustStream(t, res, sv, combSrc)
				if m.Frames != tt.n-tt.lead || m.PRP.Pairs != tt.n || m.PRP.OnlyA+m.PRP.OnlyB != 0 {
					t.Errorf("%s: кадров %d, пар %d, только A %d, только B %d; ожидается %d кадров и %d пар",
						sv, m.Frames, m.PRP.Pairs, m.PRP.OnlyA, m.PRP.OnlyB, tt.n-tt.lead, tt.n)
				}
				if n, bad := combSteps(log, sv); n != int(tt.n-tt.lead) || bad != 0 {
					t.Errorf("%s: dispatch объединённого %d кадров, шагов smpCnt ≠ 1: %d", sv, n, bad)
				}
			}
		})
	}
}

func TestPRPLanMissing(t *testing.T) {
	type miss struct {
		start, end uint64 // номера кадров в файле LAN, где отсчёты есть
		count      uint32
		present    LAN
		missing    LAN
		sev        Severity
		flags      EventFlags
	}
	gen := func(defects ...svtest.Defect) []svtest.Packet {
		return svtest.Generate(svtest.StreamLE("AMU1", 6000), defects...)
	}
	// deadB: LAN B у AMU1 пропадает с кадра 3000 до конца; файл eth1
	// продолжается кадрами AMU2 ещё 100 кадров (25 мс).
	deadB := func() [][]svtest.Packet {
		a := svtest.Generate(svtest.StreamLE("AMU1", 6000), lossIn(svtest.LanB, 3000, 3000))
		c := svtest.StreamLE("AMU2", 6100)
		c.Src = macB
		return pairFiles(svtest.Mix(a, svtest.Generate(c)))
	}()
	eth0, eth1, _ := svtest.SplitPRP(gen())

	tests := []struct {
		name    string
		files   [][]svtest.Packet
		want    []miss
		seqGaps uint64 // PRP_SEQ_GAP
	}{
		{
			name:  "потеря 5 кадров в LAN A",
			files: pairFiles(gen(lossIn(svtest.LanA, 1000, 5))),
			// Кадры 1000…1004 в eth1 — номера 1001…1005.
			want:    []miss{{1001, 1005, 5, LANB, LANA, Error, 0}},
			seqGaps: 1,
		},
		{
			name:  "потеря 2 кадров в LAN B, обе LAN в одном файле",
			files: [][]svtest.Packet{gen(lossIn(svtest.LanB, 1000, 2))},
			// Кадры идут A0 B0 A1 B1…: A1000 — номер 2001, A1001 — 2002.
			want:    []miss{{2001, 2002, 2, LANA, LANB, Error, 0}},
			seqGaps: 1,
		},
		{
			name:    "потеря в LAN B при сдвиге LAN B на 2 мс",
			files:   pairFiles(svtest.Generate(skewed(6000, 2*time.Millisecond), lossIn(svtest.LanB, 1000, 3))),
			want:    []miss{{1001, 1003, 3, LANA, LANB, Error, 0}},
			seqGaps: 1,
		},
		{
			name:  "потери в A и в B в разных местах",
			files: pairFiles(gen(lossIn(svtest.LanA, 1000, 1), lossIn(svtest.LanB, 2000, 3))),
			want: []miss{
				{1001, 1001, 1, LANB, LANA, Error, 0},
				{2000, 2002, 3, LANA, LANB, Error, 0},
			},
			seqGaps: 2,
		},
		{
			name:  "потеря A и сразу за ней B",
			files: pairFiles(gen(lossIn(svtest.LanA, 1000, 2), lossIn(svtest.LanB, 1002, 2))),
			want: []miss{
				{1001, 1002, 2, LANB, LANA, Error, 0},
				{1001, 1002, 2, LANA, LANB, Error, 0},
			},
			seqGaps: 2,
		},
		{
			name:    "потеря в обеих LAN — не LAN_MISSING",
			files:   pairFiles(gen(lossIn(0, 1000, 5))),
			seqGaps: 2,
		},
		{
			name:  "пауза публикации — не LAN_MISSING",
			files: pairFiles(svtest.Generate(svtest.StreamLE("AMU1", 8000), svtest.Defect{Kind: svtest.DefectPause, At: 4000, Dur: time.Second})),
		},
		{
			name:  "дубль в LAN A — не LAN_MISSING",
			files: pairFiles(gen(svtest.Defect{Kind: svtest.DefectDuplicate, At: 1000, Lan: svtest.LanA})),
		},
		{
			name:  "eth1 начинается позже, eth0 кончается раньше",
			files: [][]svtest.Packet{eth0[:len(eth0)-300], eth1[200:]},
		},
		{
			name:  "eth0 начинается позже, eth1 кончается раньше",
			files: [][]svtest.Packet{eth0[150:], eth1[:len(eth1)-10]},
		},
		{
			name:    "потеря в первые 50 мс файла: артефакт старта",
			files:   pairFiles(gen(lossIn(svtest.LanB, 20, 2))),
			want:    []miss{{21, 22, 2, LANA, LANB, Info, FlagStartArtifact}},
			seqGaps: 1,
		},
		{
			// Кадры смеси идут AMU1, AMU2 по очереди: кадр 3000 AMU1
			// в eth0 — номер 6001, последний (5999) — 11999.
			name:  "LAN B пропала до конца файла",
			files: deadB,
			want:  []miss{{6001, 11999, 3000, LANA, LANB, Error, 0}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, log := runSpy(t, DefaultConfig(), tt.files...)
			var codes []Code
			if len(tt.want) > 0 {
				codes = append(codes, CodePRPLanMissing)
			}
			if tt.seqGaps > 0 {
				codes = append(codes, CodePRPSeqGap)
			}
			wantGroupCodes(t, res, codes...)
			evs := eventsByCode(res)[CodePRPLanMissing]
			if len(evs) != len(tt.want) {
				t.Fatalf("PRP_LAN_MISSING: %d событий, ожидается %d: %+v", len(evs), len(tt.want), evs)
			}
			var only uint64
			for i, w := range tt.want {
				ev := &evs[i]
				got := miss{ev.StartFrame, ev.EndFrame, ev.Count, ev.FrameLAN, otherLAN(ev.FrameLAN), ev.Severity, ev.Flags}
				if got != w || ev.Source != combSrc || ev.Stream.SvID != "AMU1" {
					t.Errorf("событие %d: %+v (src %+v), ожидается %+v", i, got, ev.Source, w)
				}
				// Кадры — из файла LAN, где отсчёты есть; smpCnt серии
				// (4000 отсч./с) подряд.
				wantFile := 0
				if len(tt.files) == 2 && w.present == LANB {
					wantFile = 1
				}
				if ev.FrameFile != wantFile || modStep(int(ev.After), int(ev.Before), 4000) != int(w.count)-1 {
					t.Errorf("событие %d: файл %d, smpCnt %d…%d; ожидается файл %d, %d отсчётов",
						i, ev.FrameFile, ev.Before, ev.After, wantFile, w.count)
				}
				only += uint64(w.count)
			}
			if n := res.Counts[CodePRPSeqGap]; n != tt.seqGaps {
				t.Errorf("PRP_SEQ_GAP: %d, ожидается %d", n, tt.seqGaps)
			}
			m := mustStream(t, res, "AMU1", combSrc)
			if m.PRP.OnlyA+m.PRP.OnlyB != only {
				t.Errorf("отсчётов только в одной LAN %d + %d, ожидается %d", m.PRP.OnlyA, m.PRP.OnlyB, only)
			}
			if _, bad := combSteps(log, "AMU1"); tt.name != "пауза публикации — не LAN_MISSING" &&
				tt.name != "потеря в обеих LAN — не LAN_MISSING" && bad != 0 {
				t.Errorf("объединённый поток: шагов smpCnt ≠ 1: %d", bad)
			}
		})
	}
}

// TestPRPLanMissingStreams: потеря в LAN A у одного из трёх потоков даёт
// событие только у него.
func TestPRPLanMissingStreams(t *testing.T) {
	streams := make([][]svtest.Packet, 0, 3)
	for i, mac := range []svtest.MAC{macA, macB, svtest.SrcMAC} {
		c := svtest.StreamLE("AMU"+string(rune('1'+i)), 4000)
		c.Src, c.StartSmpCnt = mac, 1000*i
		var d []svtest.Defect
		if i == 1 {
			d = append(d, lossIn(svtest.LanA, 2000, 10))
		}
		streams = append(streams, svtest.Generate(c, d...))
	}
	res := run(t, DefaultConfig(), pairFiles(svtest.Mix(streams...))...)
	wantGroupCodes(t, res, CodePRPLanMissing, CodePRPSeqGap)
	evs := eventsByCode(res)[CodePRPLanMissing]
	if len(evs) != 1 || evs[0].Stream.SvID != "AMU2" || evs[0].Count != 10 {
		t.Errorf("PRP_LAN_MISSING: %+v", evs)
	}
	for i := range res.Streams {
		m := &res.Streams[i]
		if m.Source == combSrc && m.Frames != 3999 { // без первого отсчёта
			t.Errorf("%s: кадров объединённого %d", m.Key.SvID, m.Frames)
		}
	}
}

// TestPRPWindowTooShort: копия LAN B позже окна ожидания — пары не
// находятся (проверка, что окно действительно задаёт ожидание).
func TestPRPWindowTooShort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PRPPairWindow = time.Millisecond
	res := run(t, cfg, pairFiles(svtest.Generate(skewed(3000, 2*time.Millisecond)))...)
	m := mustStream(t, res, "AMU1", combSrc)
	if m.PRP.Pairs != 0 {
		t.Errorf("пар %d при сдвиге больше окна", m.PRP.Pairs)
	}
	if res.Counts[CodePRPLanMissing] == 0 {
		t.Error("нет PRP_LAN_MISSING при сдвиге больше окна")
	}
}
