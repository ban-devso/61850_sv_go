package analysis

import (
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// SYNC_CHANGE [02, 3.4]: смена smpSynch в потоке; метрики SyncMetrics.

// syncDefect — смена smpSynch на v начиная с кадра at.
func syncDefect(at, v int) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectSmpSynch, At: at, Value: v}
}

func TestSyncChange(t *testing.T) {
	type change struct {
		start, end    uint64 // кадры события
		before, after int64
		flags         EventFlags
	}
	tests := []struct {
		name    string
		initial uint8
		defects []svtest.Defect
		want    []change
		// reserved — есть SMPSYNCH_RESERVED (проверяет identity_test.go).
		reserved bool
	}{
		{name: "smpSynch = 1 без смен", initial: 1},
		{name: "smpSynch = 0 без смен", initial: 0},
		{
			name: "1 → 0: потеря", initial: 1,
			defects: []svtest.Defect{syncDefect(1000, 0)},
			want:    []change{{1000, 1001, 1, 0, FlagSyncLost}},
		},
		{
			name: "2 → 0: потеря", initial: 2,
			defects: []svtest.Defect{syncDefect(1000, 0)},
			want:    []change{{1000, 1001, 2, 0, FlagSyncLost}},
		},
		{
			name: "локальный источник 5 → 0: потеря", initial: 5,
			defects: []svtest.Defect{syncDefect(1000, 0)},
			want:    []change{{1000, 1001, 5, 0, FlagSyncLost}},
		},
		{
			name: "0 → 1: восстановление", initial: 0,
			defects: []svtest.Defect{syncDefect(1000, 1)},
			want:    []change{{1000, 1001, 0, 1, FlagSyncRestored}},
		},
		{
			name: "0 → 2: восстановление", initial: 0,
			defects: []svtest.Defect{syncDefect(1000, 2)},
			want:    []change{{1000, 1001, 0, 2, FlagSyncRestored}},
		},
		{
			name: "1 → 2: без флага", initial: 1,
			defects: []svtest.Defect{syncDefect(1000, 2)},
			want:    []change{{1000, 1001, 1, 2, 0}},
		},
		{
			name: "1 → 0 → 1", initial: 1,
			defects: []svtest.Defect{syncDefect(1000, 0), syncDefect(3000, 1)},
			want: []change{
				{1000, 1001, 1, 0, FlagSyncLost},
				{3000, 3001, 0, 1, FlagSyncRestored},
			},
		},
		{
			name: "в прогреве: смена на кадре 10", initial: 1,
			defects: []svtest.Defect{syncDefect(10, 0)},
			want:    []change{{10, 11, 1, 0, FlagSyncLost}},
		},
		{
			// Резервное значение — SMPSYNCH_RESERVED, смена сравнивается
			// с последним нерезервным: 1 → 0 — потеря (identity.go).
			name: "резерв 1 → 3 → 0: SMPSYNCH_RESERVED и потеря 1 → 0", initial: 1,
			defects:  []svtest.Defect{syncDefect(1000, 3), syncDefect(2000, 0)},
			want:     []change{{2000, 2001, 1, 0, FlagSyncLost}},
			reserved: true,
		},
		{
			name: "резерв 1 → 4 → 1: только SMPSYNCH_RESERVED", initial: 1,
			defects:  []svtest.Defect{syncDefect(1000, 4), syncDefect(2000, 1)},
			reserved: true,
		},
		{
			name: "0 → 255: только SMPSYNCH_RESERVED", initial: 0,
			defects:  []svtest.Defect{syncDefect(1000, 255)},
			reserved: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := leStream("AMU1", macA, 5000)
			c.SmpSynch = tt.initial
			res := run(t, DefaultConfig(), svtest.Generate(c, tt.defects...))
			var codes []Code
			if len(tt.want) > 0 {
				codes = append(codes, CodeSyncChange)
			}
			if tt.reserved {
				codes = append(codes, CodeSmpSynchReserved)
			}
			wantCodes(t, res, codes...)
			evs := eventsByCode(res)[CodeSyncChange]
			if len(evs) != len(tt.want) {
				t.Fatalf("SYNC_CHANGE: %d событий, ожидается %d: %+v", len(evs), len(tt.want), evs)
			}
			for i, w := range tt.want {
				ev := &evs[i]
				got := change{ev.StartFrame, ev.EndFrame, ev.Before, ev.After, ev.Flags}
				if got != w || ev.Severity != Error || ev.Count != 1 || ev.Source != (Source{0, LANNone}) {
					t.Errorf("событие %d: %+v (sev %s, count %d, src %+v), ожидается %+v",
						i, got, ev.Severity, ev.Count, ev.Source, w)
				}
			}
		})
	}
}

// TestSyncChangePRP: смена видна в каждой LAN; объединённый поток событие
// не дублирует (smpSynch — свойство источника, а не сети).
func TestSyncChangePRP(t *testing.T) {
	eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 5000), syncDefect(2000, 0)))
	res := run(t, DefaultConfig(), eth0, eth1)
	wantCodes(t, res, CodeSyncChange)
	evs := eventsByCode(res)[CodeSyncChange]
	if len(evs) != 2 {
		t.Fatalf("SYNC_CHANGE: %d событий, ожидается 2 (LAN A и B): %+v", len(evs), evs)
	}
	for _, ev := range evs {
		if ev.Source.File == CombinedFile || ev.Flags != FlagSyncLost || ev.EndFrame != 2001 {
			t.Errorf("событие %+v", ev)
		}
	}
	m := mustStream(t, res, "AMU1", Source{CombinedFile, LANAB})
	if m.Sync.First != 1 || m.Sync.Last != 0 || m.Sync.Changes != 1 {
		t.Errorf("метрики объединённого потока: %+v", m.Sync)
	}
}

func TestSyncMetrics(t *testing.T) {
	const period = 250 * time.Microsecond
	c := leStream("AMU1", macA, 8000)
	pkts := svtest.Generate(c, syncDefect(2000, 0), syncDefect(4000, 2), syncDefect(6000, 4))
	res := run(t, DefaultConfig(), pkts)
	m := mustStream(t, res, "AMU1", Source{0, LANNone})
	want := SyncMetrics{
		// Смена 2 → 4 (резерв) — SMPSYNCH_RESERVED, а не SYNC_CHANGE.
		First: 1, Last: 4, Changes: 2,
		// Время состояния — от кадра со значением до следующего кадра:
		// кадры [0, 2000) — 1, [2000, 4000) — 0, [4000, 6000) — 2,
		// [6000, 7999) — прочее (последний кадр времени не добавляет).
		Time: [SyncStates]time.Duration{2000 * period, 2000 * period, 2000 * period, 1999 * period},
	}
	if m.Sync != want {
		t.Errorf("метрики %+v, ожидается %+v", m.Sync, want)
	}
}

// TestSyncTimeSkipsBack: отрицательный dt (метка назад) во время
// состояний не входит.
func TestSyncTimeSkipsBack(t *testing.T) {
	c := leStream("AMU1", macA, 100)
	pkts := svtest.Generate(c, svtest.Defect{Kind: svtest.DefectTimeBack, At: 50, Dur: time.Millisecond})
	res := run(t, DefaultConfig(), pkts)
	m := mustStream(t, res, "AMU1", Source{0, LANNone})
	var total time.Duration
	for _, d := range m.Sync.Time {
		total += d
	}
	// 99 интервалов по 250 мкс; кадр 50 сдвинут на 1 мс назад: интервал
	// 49 → 50 отрицательный и не учитывается, 50 → 51 длиннее на 1 мс.
	if want := 98*250*time.Microsecond + time.Millisecond; total != want || m.Sync.Time[1] != total {
		t.Errorf("время состояний %v (всего %v), ожидается %v в состоянии 1", m.Sync.Time, total, want)
	}
}
