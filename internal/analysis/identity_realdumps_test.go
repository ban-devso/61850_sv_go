//go:build realdumps

package analysis

import (
	"encoding/json"
	"strconv"
	"testing"
)

// Приёмка группы «конфигурация и идентификация» на реальных дампах.
// Эталон — tools/pyref/svident.py (testdata/golden/real/accept/svident.jsonl,
// пересчитывается sh tools/pyref/svaccept.sh). По [05, 11.1] на дампах
// confRev = 1, smpSynch = 1, Simulate = 0, APPID 0x4000, dst 01:0c:cd:04:*,
// тег 802.1Q во всех кадрах, gmIdentity нет: из кодов группы ожидается
// только VLAN_PRIORITY — по событию на файл с priority ≠ 4.

// accIdent — строка svident.py по файлу.
type accIdent struct {
	File           string         `json:"file"`
	Keys           int            `json:"keys"`
	Priority       map[string]int `json:"priority"`
	VLANMissing    int            `json:"vlan_missing"`
	APPIDRange     int            `json:"appid_range"`
	DstBadE        int            `json:"dst_bad_e"`
	DstBadW        int            `json:"dst_bad_w"`
	SvIDConflict   int            `json:"svid_conflict"`
	Simulate       int            `json:"simulate"`
	SimStarts      int            `json:"sim_starts"`
	ConfRev        int            `json:"confrev"`
	Reserved       int            `json:"reserved"`
	ReservedStarts int            `json:"reserved_starts"`
	GM             int            `json:"gm"`
}

// loadAccIdent читает эталон svident.py по файлам.
func loadAccIdent(t *testing.T) map[string]*accIdent {
	t.Helper()
	out := map[string]*accIdent{}
	for _, l := range accLines(t, "svident.jsonl") {
		var r accIdent
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("svident.jsonl: %v", err)
		}
		out[r.File] = &r
	}
	return out
}

// addIdentCounts дописывает ожидаемые счётчики кодов группы по эталону
// svident.py (для accExpectedCounts). MU_ASYNC — при одном gmIdentity
// в файле 0; иначе число событий зависит от долей групп, и сверка
// потребует разбора.
func addIdentCounts(w *[NumCodes]uint64, r *accIdent) {
	if r == nil {
		return
	}
	if len(r.Priority) > 0 {
		w[CodeVLANPriority] = 1
	}
	w[CodeVLANMissing] = uint64(r.VLANMissing)         //nolint:gosec // ≥ 0
	w[CodeAPPIDRange] = uint64(r.APPIDRange)           //nolint:gosec // ≥ 0
	w[CodeDstMACBad] = uint64(r.DstBadE + r.DstBadW)   //nolint:gosec // ≥ 0
	w[CodeSvIDConflict] = uint64(r.SvIDConflict)       //nolint:gosec // ≥ 0
	w[CodeSimulation] = uint64(r.SimStarts)            //nolint:gosec // ≥ 0
	w[CodeConfRevChange] = uint64(r.ConfRev)           //nolint:gosec // ≥ 0
	w[CodeSmpSynchReserved] = uint64(r.ReservedStarts) //nolint:gosec // ≥ 0
}

func TestRealDumpsIdentity(t *testing.T) {
	ref := loadAccIdent(t)
	cfg := DefaultConfig()
	files := realFiles(t)
	var withPrio int
	for _, f := range files {
		r := ref[f]
		if r == nil {
			t.Fatalf("%s: нет в svident.jsonl", f)
		}
		res := runReal(t, cfg, f)

		// VLAN_PRIORITY: одно событие файла, число ключей по priority.
		evs := eventsByCode(res)[CodeVLANPriority]
		want := [maxVLANPriority + 1]int{}
		for p, n := range r.Priority {
			k, err := strconv.Atoi(p)
			if err != nil {
				t.Fatal(err)
			}
			want[k] = n
		}
		switch {
		case len(r.Priority) == 0 && len(evs) != 0:
			t.Errorf("%s: VLAN_PRIORITY %d, ожидается нет", f, len(evs))
		case len(r.Priority) > 0 && len(evs) != 1:
			t.Errorf("%s: VLAN_PRIORITY %d событий, ожидается одно", f, len(evs))
		case len(evs) == 1:
			ev := &evs[0]
			if got := ev.PriorityCounts(); got != want || ev.After != int64(cfg.VLANPriority) ||
				ev.Stream != (StreamKey{}) || ev.Source != (Source{File: 0}) {
				t.Errorf("%s: %s, по svident.py %v", f, mxDescribe(ev), r.Priority)
			}
			withPrio++
			t.Logf("%s: %s", f, ev.Message())
		}

		// Метрики потоков: Simulate, confRev, резервные smpSynch, gmIdentity.
		var sim, conf, reserved uint64
		for i := range res.Streams {
			m := &res.Streams[i]
			if m.Source.File == CombinedFile {
				continue
			}
			sim += m.Identity.SimulateFrames
			conf += m.Identity.ConfRevChanges
			reserved += m.Identity.SmpSynchReserved
			if r.GM == 0 && len(m.Identity.GmIdentities) != 0 {
				t.Errorf("%s %s: gmIdentity %v, по svident.py нет", f, m.Key.SvID, m.Identity.GmIdentities)
			}
		}
		if sim != uint64(r.Simulate) || conf != uint64(r.ConfRev) || reserved != uint64(r.Reserved) { //nolint:gosec // ≥ 0
			t.Errorf("%s: Simulate %d, смен confRev %d, резервных smpSynch %d; по svident.py %d, %d, %d",
				f, sim, conf, reserved, r.Simulate, r.ConfRev, r.Reserved)
		}
		// Остальные коды группы на дампах не ожидаются [05, 11.1].
		for _, c := range []Code{
			CodeConfRevChange, CodeSimulation, CodeSmpSynchReserved, CodeVLANMissing,
			CodeAPPIDRange, CodeDstMACBad, CodeSvIDConflict, CodeMUAsync,
		} {
			var w [NumCodes]uint64
			addIdentCounts(&w, r)
			if res.Counts[c] != w[c] {
				t.Errorf("%s: %s %d, по svident.py %d", f, c, res.Counts[c], w[c])
			}
		}
	}
	if withPrio != 71 {
		t.Errorf("файлов с VLAN_PRIORITY %d, ожидается 71 (priority 6 и 7 [05, 11.1])", withPrio)
	}
}
