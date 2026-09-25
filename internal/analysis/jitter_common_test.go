package analysis

import (
	"cmp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Флаг «общая причина» TIME_JITTER [PLAN, этап 5]: задержки кадров,
// совпавшие по времени захвата у многих потоков файла.

// stall — задержка кадров в хосте захвата или коммутаторе на stallDur:
// кадры потоков streams (пусто — всех), пришедшие в [at, at+stallDur) от
// svtest.Epoch, получают метки at+stallDur, +1 мкс, … (выпуск пачкой).
// Копия кадров, упорядоченная по времени.
func stall(pkts []svtest.Packet, at time.Duration, streams ...int) []svtest.Packet {
	out := slices.Clone(pkts)
	from := svtest.Epoch + at.Nanoseconds()
	to := from + stallDur.Nanoseconds()
	k := int64(0)
	for i := range out {
		p := &out[i]
		if p.TS < from || p.TS >= to || len(streams) > 0 && !slices.Contains(streams, p.Stream) {
			continue
		}
		p.TS = to + k*1000
		k++
	}
	slices.SortStableFunc(out, func(a, b svtest.Packet) int { return cmp.Compare(a.TS, b.TS) })
	return out
}

// stallDur — задержка 600 мкс; stallAt — её начало через 10 мкс после
// отсчёта (4000/1) на ms мс от начала: переход через задержку ≈ 610 мкс,
// |dt − 250 мкс| ≥ 300 мкс — TIME_JITTER, не пауза (dt < 5·Δt) [02, 3.4].
const stallDur = 600 * time.Microsecond

func stallAt(ms int) time.Duration {
	return time.Duration(ms)*time.Millisecond + 10*time.Microsecond
}

// jitterFlags — события TIME_JITTER по svID: Count и флаг общей причины.
func jitterFlags(t *testing.T, res *Result) map[string][2]int {
	t.Helper()
	out := map[string][2]int{}
	for _, ev := range eventsByCode(res)[CodeTimeJitter] {
		if _, ok := out[ev.Stream.SvID]; ok {
			t.Errorf("%s: второе окно TIME_JITTER %s", ev.Stream.SvID, mxDescribe(&ev))
		}
		c := 0
		if ev.Flags.Has(FlagCommonCause) {
			c = 1
		}
		out[ev.Stream.SvID] = [2]int{int(ev.Count), c}
	}
	return out
}

func TestJitterCommonCause(t *testing.T) {
	all := func(n int, v [2]int) map[string][2]int {
		m := map[string][2]int{}
		for i := range n {
			m["AMU"+itoa(int64(i+1))] = v
		}
		return m
	}
	tests := []struct {
		name  string
		n     int // потоков в файле
		pkts  func(p []svtest.Packet) []svtest.Packet
		want  map[string][2]int // svID → {Count, общая причина}
		total uint64            // задержек, признанных общими
	}{
		{
			name: "все 8 потоков — общая",
			n:    8,
			pkts: func(p []svtest.Packet) []svtest.Packet { return stall(p, stallAt(1500)) },
			want: all(8, [2]int{1, 1}), total: 8,
		},
		{
			name: "в прогреве, все 8 потоков — общая",
			n:    8,
			pkts: func(p []svtest.Packet) []svtest.Packet { return stall(p, stallAt(200)) },
			want: all(8, [2]int{1, 1}), total: 8,
		},
		{
			name: "4 из 8 — доля 0,5, общая",
			n:    8,
			pkts: func(p []svtest.Packet) []svtest.Packet {
				return stall(p, stallAt(1500), 0, 2, 4, 6)
			},
			want:  map[string][2]int{"AMU1": {1, 1}, "AMU3": {1, 1}, "AMU5": {1, 1}, "AMU7": {1, 1}},
			total: 4,
		},
		{
			name: "3 из 8 — меньше доли",
			n:    8,
			pkts: func(p []svtest.Packet) []svtest.Packet { return stall(p, stallAt(1500), 0, 1, 2) },
			want: map[string][2]int{"AMU1": {1, 0}, "AMU2": {1, 0}, "AMU3": {1, 0}},
		},
		{
			name: "один поток",
			n:    8,
			pkts: func(p []svtest.Packet) []svtest.Packet { return stall(p, stallAt(1500), 5) },
			want: map[string][2]int{"AMU6": {1, 0}},
		},
		{
			name: "оба потока из 2 — меньше JitterCommonMinStreams",
			n:    2,
			pkts: func(p []svtest.Packet) []svtest.Packet { return stall(p, stallAt(1500)) },
			want: all(2, [2]int{1, 0}),
		},
		{
			name: "3 потока из 3",
			n:    3,
			pkts: func(p []svtest.Packet) []svtest.Packet { return stall(p, stallAt(1500)) },
			want: all(3, [2]int{1, 1}), total: 3,
		},
		{
			// Потоки 1 и 2 задержаны на 8 мс позже потока 0: в окне 10 мс.
			name: "разброс 8 мс — в окне",
			n:    3,
			pkts: func(p []svtest.Packet) []svtest.Packet {
				p = stall(p, stallAt(1500), 0)
				return stall(p, stallAt(1508), 1, 2)
			},
			want: all(3, [2]int{1, 1}), total: 3,
		},
		{
			name: "разброс 12 мс — вне окна",
			n:    3,
			pkts: func(p []svtest.Packet) []svtest.Packet {
				p = stall(p, stallAt(1500), 0)
				return stall(p, stallAt(1512), 1, 2)
			},
			want: all(3, [2]int{1, 0}),
		},
		{
			// Общие — задержки на 0,5 и 1,5 с (все 3 потока); на 1,0 с —
			// только у 2 потоков. Окна AMU1 и AMU3: 2 общие из 3 —
			// большинство; AMU2: 2 общие из 4 — ровно половина, не
			// большинство.
			name: "большинство задержек окна",
			n:    3,
			pkts: func(p []svtest.Packet) []svtest.Packet {
				p = stall(p, stallAt(500))
				p = stall(p, stallAt(1000), 0, 2)
				p = stall(p, stallAt(1500), 0, 1, 2)
				p = stall(p, stallAt(2000), 1)
				return stall(p, stallAt(2500), 1)
			},
			want:  map[string][2]int{"AMU1": {3, 1}, "AMU2": {4, 0}, "AMU3": {3, 1}},
			total: 6,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts(mixAligned(tt.n, nil)))
			wantCodes(t, res, CodeTimeJitter)
			got := jitterFlags(t, res)
			if !mapsEqual(got, tt.want) {
				t.Errorf("TIME_JITTER {Count, общая} %v, ожидается %v", got, tt.want)
			}
			var total uint64
			for i := range res.Streams {
				total += res.Streams[i].Timing.JitterCommon
			}
			if total != tt.total {
				t.Errorf("JitterCommon %d, ожидается %d", total, tt.total)
			}
			for _, ev := range eventsByCode(res)[CodeTimeJitter] {
				has := strings.Contains(ev.Message(), ", общая причина: хост захвата или коммутатор")
				if has != ev.Flags.Has(FlagCommonCause) {
					t.Errorf("текст %q при флагах %v", ev.Message(), ev.Flags.Names())
				}
			}
		})
	}
}

// TestJitterCommonHeld: окно TIME_JITTER закрывается следующей задержкой
// потока раньше, чем решено сопоставление его задержки (задержки других
// потоков приходят позже, в пределах окна сопоставления): закрытое окно ждёт
// решения, флаг ставится по нему, а не по состоянию на момент закрытия.
func TestJitterCommonHeld(t *testing.T) {
	cfg := DefaultConfig()
	cfg.JitterAggregate = 5 * time.Millisecond
	p := mixAligned(3, nil)
	// Поток 0: задержки на 1,500 и 1,506 с (вторая закрывает окно агрегации
	// 5 мс); потоки 1 и 2 — на 1,508 с: все в окне сопоставления 10 мс
	// первой задержки.
	p = stall(p, stallAt(1500), 0)
	p = stall(p, stallAt(1506), 0)
	p = stall(p, stallAt(1508), 1, 2)
	res := run(t, cfg, p)
	evs := eventsByCode(res)[CodeTimeJitter]
	var first []Event
	for _, ev := range evs {
		if !ev.Flags.Has(FlagCommonCause) {
			t.Errorf("без общей причины: %s", mxDescribe(&ev))
		}
		if ev.Stream.SvID == "AMU1" {
			first = append(first, ev)
		}
	}
	if len(evs) != 4 || len(first) != 2 {
		t.Fatalf("TIME_JITTER: %d событий, у AMU1 %d", len(evs), len(first))
	}
}

func mapsEqual(a, b map[string][2]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}
