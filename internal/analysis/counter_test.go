package analysis

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Группа «формат и счётчик» [02, 3.4]: SV_LENGTH_BAD, ASDU_FIELD_SIZE,
// NOASDU_MISMATCH, SMPCNT_RANGE, SMPCNT_BACK, DUPLICATE и CounterMetrics.

// counterCodes — коды группы.
var counterCodes = []Code{
	CodeSVLengthBad, CodeASDUFieldSize, CodeNoASDUMismatch,
	CodeSmpCntRange, CodeSmpCntBack, CodeDuplicate,
}

// wantCounterCodes проверяет, что из кодов группы в результате есть ровно
// codes: разрывы и прочие коды других групп здесь не проверяются.
func wantCounterCodes(t testing.TB, res *Result, codes ...Code) {
	t.Helper()
	var got []Code
	for _, c := range counterCodes {
		if res.Counts[c] > 0 {
			got = append(got, c)
		}
	}
	want := slices.Clone(codes)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("коды группы %v, ожидаются %v", got, want)
		for i := range res.Events[:min(len(res.Events), 10)] {
			ev := &res.Events[i]
			t.Logf("  %s %s src=%v кадры %d–%d %d→%d", ev.Code, ev.Stream.SvID, ev.Source,
				ev.StartFrame, ev.EndFrame, ev.Before, ev.After)
		}
	}
}

// counterStream8k — поток без RCT 4000/1 на 2 с: дефекты ставятся после
// первого переноса smpCnt (кадр 4000), вне буфера прогрева.
func counterStream8k() svtest.StreamConfig {
	return leStream("AMU1", macA, 8000)
}

// patchSmpCnt возвращает копию кадра с smpCnt первого ASDU svID = v.
func patchSmpCnt(t testing.TB, p svtest.Packet, svID string, v uint16) svtest.Packet {
	t.Helper()
	pat := append([]byte{0x80, byte(len(svID))}, svID...)
	pat = append(pat, 0x82, 0x02)
	i := bytes.Index(p.Data, pat)
	if i < 0 {
		t.Fatal("в кадре нет smpCnt")
	}
	p.Data = slices.Clone(p.Data)
	p.Data[i+len(pat)], p.Data[i+len(pat)+1] = byte(v>>8), byte(v)
	return p
}

// replaceFrame заменяет кадр k потока counterStream8k испорченным кадром
// с тем же ключом потока, smpCnt и меткой.
func replaceFrame(pkts []svtest.Packet, k int, mutate func(f *svtest.Frame)) []svtest.Packet {
	out := slices.Clone(pkts)
	f := svtest.NewFrame("AMU1", uint16(k%4000)) //nolint:gosec // < 4000
	f.Src = macA
	f.VLANs = []svtest.VLAN{{Priority: testPriority, VID: 2}}
	mutate(&f)
	out[k].Data = f.Encode()
	return out
}

func TestCounterClean(t *testing.T) {
	res := run(t, DefaultConfig(), svtest.Generate(counterStream8k()))
	wantCodes(t, res)
	m := mustStream(t, res, "AMU1", Source{0, LANNone}).Counter
	want := CounterMetrics{
		MinSmpCnt: 0, MaxSmpCnt: 3999, OrderOK: true,
		NoASDUMin: 1, NoASDUMax: 1,
		Tags:        0x80 | 0x20 | 0x08 | 0x04 | 0x01, // 80 82 83 85 87
		ChannelsMin: 8, ChannelsMax: 8,
		ConfRevFirst: 1, ConfRevLast: 1,
	}
	if m != want {
		t.Errorf("метрики\n %+v, ожидается\n %+v", m, want)
	}
	if s := m.Tags.String(); s != "80 82 83 85 87" {
		t.Errorf("теги %q", s)
	}
}

func TestCounterMetricsFields(t *testing.T) {
	c := counterStream8k()
	c.Channels = 3
	rt := uint16(4000)
	c.Template = &svtest.Frame{ASDUs: []svtest.ASDU{{
		SmpRate: &rt, RefrTm: make([]byte, 8), GmIdentity: make([]byte, 8),
	}}}
	pkts := svtest.Generate(c, svtest.Defect{Kind: svtest.DefectConfRev, At: 6000, Value: 7},
		svtest.Defect{Kind: svtest.DefectLoss, At: 5000, N: 3})
	res := run(t, DefaultConfig(), pkts)
	wantCounterCodes(t, res)
	m := mustStream(t, res, "AMU1", Source{0, LANNone}).Counter
	if !m.HasSmpRate || !m.HasRefrTm || !m.HasGmIdentity || m.ChannelsMin != 3 || m.ChannelsMax != 3 {
		t.Errorf("поля ASDU: %+v", m)
	}
	if m.Tags.String() != "80 82 83 84 85 86 87 89" || m.TagsVaried {
		t.Errorf("теги %q, различаются %v", m.Tags, m.TagsVaried)
	}
	if m.ConfRevFirst != 1 || m.ConfRevLast != 7 {
		t.Errorf("confRev %d → %d", m.ConfRevFirst, m.ConfRevLast)
	}
	// Потеря 3 кадров — разрыв по счётчику: порядок нарушен без событий группы.
	if m.OrderOK || m.Gaps != 1 || m.Backs != 0 || m.Duplicates != 0 {
		t.Errorf("порядок: %+v", m)
	}
}

func TestCounterDuplicate(t *testing.T) {
	dup := func(at int, lan uint8) svtest.Defect {
		return svtest.Defect{Kind: svtest.DefectDuplicate, At: at, Lan: lan}
	}
	pair := svtest.StreamLE("AMU1", 8000)
	pair.PRP.LanSkew = 10 * time.Microsecond
	eth0, eth1, prp0 := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 8000), dup(5000, svtest.LanA)))

	tests := []struct {
		name  string
		names []string
		files [][]svtest.Packet
		want  []Source // источники с DUPLICATE (по одному событию)
		cnt   int64    // повторённый smpCnt
	}{
		{
			name:  "файл без RCT",
			names: []string{"file0.pcap"},
			files: [][]svtest.Packet{svtest.Generate(counterStream8k(), dup(5000, 0))},
			want:  []Source{{0, LANNone}},
			cnt:   1000,
		},
		{
			name:  "одна LAN (eth0)",
			names: []string{"eth0"},
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 8000), dup(5000, 0))},
			want:  []Source{{0, LANA}},
			cnt:   1000,
		},
		{
			// В prp0 дубль — PRP_DUP_LEAK вместо DUPLICATE [PLAN, уточнения
			// п. 17] (prp_p1_test.go).
			name:  "eth0, eth1, prp0: дубль LAN A проходит LRE",
			names: []string{"eth0", "eth1", "prp0"},
			files: [][]svtest.Packet{eth0, eth1, prp0},
			want:  []Source{{0, LANA}},
			cnt:   1000,
		},
		{
			name:  "пара A/B в одном файле: дубль в каждой LAN, объединённого нет",
			names: []string{"file0.pcap"},
			files: [][]svtest.Packet{svtest.Generate(pair, dup(5000, 0))},
			want:  []Source{{0, LANA}, {0, LANB}},
			cnt:   1000,
		},
		{
			name:  "шаг назад на 1 — повтор smpCnt",
			names: []string{"file0.pcap"},
			files: [][]svtest.Packet{svtest.Generate(counterStream8k(),
				svtest.Defect{Kind: svtest.DefectSmpCntBack, At: 5000, N: 1})},
			want: []Source{{0, LANNone}},
			cnt:  999,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runNamed(t, DefaultConfig(), tt.names, tt.files...)
			wantCounterCodes(t, res, CodeDuplicate)
			evs := eventsByCode(res)[CodeDuplicate]
			got := make([]Source, 0, len(evs))
			for i := range evs {
				ev := &evs[i]
				got = append(got, ev.Source)
				if ev.Before != tt.cnt || ev.After != tt.cnt || ev.Severity != Error {
					t.Errorf("событие %+v: smpCnt %d→%d", ev.Source, ev.Before, ev.After)
				}
				if ev.StartFrame >= ev.EndFrame {
					t.Errorf("событие %+v: кадры %d–%d", ev.Source, ev.StartFrame, ev.EndFrame)
				}
				m := mustStream(t, res, "AMU1", ev.Source).Counter
				if m.Duplicates != 1 || m.OrderOK {
					t.Errorf("метрики %+v: дублей %d, порядок %v", ev.Source, m.Duplicates, m.OrderOK)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("DUPLICATE в источниках %v, ожидаются %v", got, tt.want)
			}
		})
	}
}

// TestCounterDuplicateDt: интервал дубля — атрибут события (27 мкс по
// умолчанию svtest, как в prp0 [05, 11.2]).
func TestCounterDuplicateDt(t *testing.T) {
	res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(),
		svtest.Defect{Kind: svtest.DefectDuplicate, At: 5000}))
	evs := eventsByCode(res)[CodeDuplicate]
	if len(evs) != 1 || evs[0].Dt != 27_000 {
		t.Fatalf("DUPLICATE: %+v", evs)
	}
}

// TestCounterCombinedNoDuplicate: в объединённом потоке A+B дубли удаляет
// группа PRP, DUPLICATE там не выдаётся.
func TestCounterCombinedNoDuplicate(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	feedFiles(t, e, svtest.Generate(ethStream("AMU1", macA, 10)))
	c := e.combinedStream(e.order[0].ks)
	for i := range 8000 {
		fr := frameObs{Num: uint64(i + 1), TS: svtest.Epoch + int64(i)*250_000, NoASDU: 1, HasRCT: true, LAN: LANA}
		e.feedStream(c, &fr, []asduObs{{SmpCnt: uint16(i % 4000)}}) //nolint:gosec // < 4000
		if i == 5000 {
			fr.Num++
			fr.TS += 27_000
			e.feedStream(c, &fr, []asduObs{{SmpCnt: uint16(i % 4000)}}) //nolint:gosec // < 4000
		}
	}
	res := e.Finish()
	wantCounterCodes(t, res)
	if m := mustStream(t, res, "AMU1", Source{CombinedFile, LANAB}).Counter; m.Duplicates != 1 {
		t.Errorf("дублей в метриках %d, ожидается 1", m.Duplicates)
	}
}

func TestCounterBack(t *testing.T) {
	tests := []struct {
		name    string
		defects []svtest.Defect
		codes   []Code
		// before, after — smpCnt события SMPCNT_BACK; restart — FlagRestart.
		before, after int64
		restart       bool
	}{
		{"шаг назад на 100", []svtest.Defect{back(5000, 100, 0)}, []Code{CodeSmpCntBack}, 999, 900, false},
		{"шаг назад на 2", []svtest.Defect{back(5000, 2, 0)}, []Code{CodeSmpCntBack}, 999, 998, false},
		{"шаг назад на 1500", []svtest.Defect{back(5000, 1500, 0)}, []Code{CodeSmpCntBack}, 999, 3500, false},
		{"перезапуск MU: 999 → 0", []svtest.Defect{back(5000, 0, 0)}, []Code{CodeSmpCntBack}, 999, 0, true},
		{"перезапуск MU: 1999 → 5", []svtest.Defect{back(6000, 0, 5)}, []Code{CodeSmpCntBack}, 1999, 5, true},
		// Скачок 2500 → 0 — вперёд на 1500 (меньше половины модуля): это
		// разрыв, его классифицирует группа «время».
		{"скачок вперёд 2500 → 0", []svtest.Defect{back(6500, 0, 0)}, nil, 0, 0, false},
		// Перестановка кадров x, x+1 → x+1, x: шаг назад на 1 между ними.
		{
			"перестановка кадров",
			[]svtest.Defect{{Kind: svtest.DefectReorder, At: 5000}},
			[]Code{CodeSmpCntBack},
			1001, 1000, false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), tt.defects...))
			wantCounterCodes(t, res, tt.codes...)
			m := mustStream(t, res, "AMU1", Source{0, LANNone}).Counter
			if m.OrderOK {
				t.Error("порядок корректен")
			}
			evs := eventsByCode(res)[CodeSmpCntBack]
			if tt.codes == nil {
				return
			}
			if len(evs) != 1 {
				t.Fatalf("SMPCNT_BACK: %d событий", len(evs))
			}
			ev := &evs[0]
			if ev.Before != tt.before || ev.After != tt.after || (ev.Flags&FlagRestart != 0) != tt.restart {
				t.Errorf("SMPCNT_BACK %d→%d, флаги %b; ожидается %d→%d, перезапуск %v",
					ev.Before, ev.After, ev.Flags, tt.before, tt.after, tt.restart)
			}
			wantRestarts := uint64(0)
			if tt.restart {
				wantRestarts = 1
			}
			if m.Backs != 1 || m.Restarts != wantRestarts {
				t.Errorf("метрики: назад %d, перезапусков %d", m.Backs, m.Restarts)
			}
		})
	}
}

// TestCounterBackAfterPause: спад smpCnt через секундную паузу (2 → 0 на
// реальных дампах [05, 11.3]) — разрыв по времени, не SMPCNT_BACK
// и не DUPLICATE: сравнение по модулю через паузу не имеет смысла.
func TestCounterBackAfterPause(t *testing.T) {
	c := counterStream8k()
	c.Frames = 12000
	pause := svtest.Defect{Kind: svtest.DefectPause, At: 4003, Dur: time.Second}
	tests := []struct {
		name    string
		defects []svtest.Defect
	}{
		{"2 → 0 через паузу", []svtest.Defect{pause, back(4003, 3, 0)}},
		{"2 → 2 через паузу", []svtest.Defect{pause, back(4003, 1, 0)}},
		{"2 → 3999 через паузу", []svtest.Defect{pause, back(4003, 4, 0)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(c, tt.defects...))
			wantCounterCodes(t, res)
		})
	}
}

func back(at, n, value int) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectSmpCntBack, At: at, N: n, Value: value}
}

func TestCounterRange(t *testing.T) {
	t.Run("один smpCnt ≥ частоты", func(t *testing.T) {
		pkts := svtest.Generate(counterStream8k())
		pkts[5000] = patchSmpCnt(t, pkts[5000], "AMU1", 4321)
		res := run(t, DefaultConfig(), pkts)
		wantCounterCodes(t, res, CodeSmpCntRange)
		evs := eventsByCode(res)[CodeSmpCntRange]
		if len(evs) != 1 || evs[0].Before != 4000 || evs[0].After != 4321 || evs[0].StartFrame != 5001 {
			t.Fatalf("SMPCNT_RANGE: %+v", evs)
		}
		m := mustStream(t, res, "AMU1", Source{0, LANNone}).Counter
		if m.OutOfRange != 1 || m.MaxSmpCnt != 4321 {
			t.Errorf("метрики: вне диапазона %d, max %d", m.OutOfRange, m.MaxSmpCnt)
		}
	})
	t.Run("smpRate 4000 при счёте до 4799", func(t *testing.T) {
		c := withSmpRate(rateStream(4800, 1, 0, 9600), 4000, nil)
		res := run(t, DefaultConfig(), svtest.Generate(c))
		// Значения вне диапазона не участвуют в SMPCNT_BACK и DUPLICATE.
		wantCounterCodes(t, res, CodeSmpCntRange)
		m := mustStream(t, res, "MU", Source{0, LANNone})
		if m.Rate != 4000 || m.Counter.OutOfRange != 2*800 || res.Counts[CodeSmpCntRange] != 2*800 {
			t.Errorf("частота %d, вне диапазона %d, событий %d", m.Rate, m.Counter.OutOfRange,
				res.Counts[CodeSmpCntRange])
		}
	})
	t.Run("noASDU 8: одно событие на кадр", func(t *testing.T) {
		c := withSmpRate(rateStream(12800, 8, 0, 3200), 12000, nil)
		res := run(t, DefaultConfig(), svtest.Generate(c))
		wantCounterCodes(t, res, CodeSmpCntRange)
		m := mustStream(t, res, "MU", Source{0, LANNone})
		if m.Counter.OutOfRange != 2*800 || res.Counts[CodeSmpCntRange] != 2*100 {
			t.Errorf("вне диапазона %d ASDU, событий %d", m.Counter.OutOfRange, res.Counts[CodeSmpCntRange])
		}
	})
}

func TestCounterFormat(t *testing.T) {
	pkts := svtest.Generate(counterStream8k())
	tests := []struct {
		name          string
		mutate        func(f *svtest.Frame)
		code          Code
		stream        bool // событие привязано к потоку AMU1
		before, after int64
	}{
		{"Length < 8", func(f *svtest.Frame) { f.Length = 3 }, CodeSVLengthBad, false, 3, 0},
		{"Length за кадром", func(f *svtest.Frame) { f.Length = 1000 }, CodeSVLengthBad, false, 1000, 0},
		{
			"confRev 2 байта", func(f *svtest.Frame) { f.ASDUs[0].FieldSize = map[byte]int{0x83: 2} },
			CodeASDUFieldSize, true, 0x83, 2,
		},
		{"noASDU 2 при одном ASDU", func(f *svtest.Frame) { f.NoASDU = 2 }, CodeNoASDUMismatch, true, 2, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), replaceFrame(pkts, 5000, tt.mutate))
			wantCounterCodes(t, res, tt.code)
			evs := eventsByCode(res)[tt.code]
			if len(evs) != 1 {
				t.Fatalf("%s: %d событий", tt.code, len(evs))
			}
			ev := &evs[0]
			if ev.StartFrame != 5001 || ev.EndFrame != 5001 || ev.Severity != Error {
				t.Errorf("кадры %d–%d, серьёзность %s", ev.StartFrame, ev.EndFrame, ev.Severity)
			}
			if tt.after != 0 && (ev.Before != tt.before || ev.After != tt.after) {
				t.Errorf("значения %d→%d, ожидается %d→%d", ev.Before, ev.After, tt.before, tt.after)
			}
			if tt.after == 0 && ev.Before != tt.before {
				t.Errorf("Length %d, ожидается %d", ev.Before, tt.before)
			}
			if got := ev.Stream.SvID == "AMU1"; got != tt.stream {
				t.Errorf("svID события %q", ev.Stream.SvID)
			}
			if ev.Stream.Src != macA || ev.Source != (Source{0, LANNone}) {
				t.Errorf("ключ события %+v, источник %+v", ev.Stream, ev.Source)
			}
			m := mustStream(t, res, "AMU1", Source{0, LANNone}).Counter
			var n uint64
			switch tt.code {
			case CodeASDUFieldSize:
				n = m.Format.FieldSize
			case CodeNoASDUMismatch:
				n = m.Format.NoASDUMismatch
			default:
				n = m.Format.LengthBad
			}
			want := uint64(0)
			if tt.stream {
				want = 1
			}
			if n != want {
				t.Errorf("проблем формата в метриках %d", n)
			}
		})
	}
}

// TestCounterNoASDUChange: смена noASDU внутри потока — NOASDU_MISMATCH
// на кадре смены.
func TestCounterNoASDUChange(t *testing.T) {
	a := rateStream(4000, 1, 0, 6000)
	b := rateStream(4000, 2, 6000, 1000) // продолжение по времени и smpCnt
	pkts := append(svtest.Generate(a), svtest.Generate(b)...)
	res := run(t, DefaultConfig(), pkts)
	wantCounterCodes(t, res, CodeNoASDUMismatch)
	evs := eventsByCode(res)[CodeNoASDUMismatch]
	if len(evs) != 1 || evs[0].Before != 1 || evs[0].After != 2 || evs[0].EndFrame != 6001 ||
		evs[0].Flags != FlagNoASDUChange {
		t.Fatalf("NOASDU_MISMATCH: %+v", evs)
	}
	if msg := evs[0].Message(); msg != "смена noASDU в потоке 1 → 2" {
		t.Errorf("текст %q", msg)
	}
	m := mustStream(t, res, "MU", Source{0, LANNone}).Counter
	if m.NoASDUChanges != 1 || m.NoASDUMin != 1 || m.NoASDUMax != 2 || !m.OrderOK {
		t.Errorf("метрики noASDU: %+v", m)
	}
}
