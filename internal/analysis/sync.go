package analysis

import "time"

// Группа «синхронизация и PRP», часть синхронизации: SYNC_CHANGE [02, 3.4].
// Файл принадлежит группе.

// SyncStates — число состояний smpSynch в метриках: 0, 1, 2 и прочие
// (5…254 — локальный источник с идентификатором, 3, 4, 255 — резерв)
// [05, 1.3].
const SyncStates = 4

// syncOther — индекс «прочих» значений smpSynch в SyncMetrics.Time.
const syncOther = SyncStates - 1

// syncEngine — состояние группы на уровне движка.
type syncEngine struct{} //nolint:unused // заготовка группы

// syncStream — состояние группы на уровне потока.
type syncStream struct {
	first, last uint8
	has         bool
	changes     uint64
	time        [SyncStates]int64 // нс
	// known — последнее нерезервное значение smpSynch (hasKnown — было):
	// с ним сравнивается следующее, резервные 3, 4, 255 пропускаются
	// (SMPSYNCH_RESERVED, identity.go).
	known    uint8
	hasKnown bool
}

// SyncMetrics — метрики группы в StreamMetrics.Sync [02, 3.5], [05, 12.4].
type SyncMetrics struct {
	// First и Last — smpSynch первого и последнего ASDU потока.
	First uint8 `json:"first"`
	Last  uint8 `json:"last"`
	// Changes — число смен smpSynch (событий SYNC_CHANGE до агрегации);
	// переходы на резервные значения и обратно не считаются.
	Changes uint64 `json:"changes"`
	// Time — время с smpSynch = 0, 1, 2 и прочими значениями (индекс 3):
	// интервал между соседними кадрами относится к значению последнего
	// ASDU предыдущего кадра; отрицательные dt не учитываются. В JSON — нс.
	Time [SyncStates]time.Duration `json:"time_ns"`
}

// syncIndex — индекс значения smpSynch в SyncMetrics.Time.
func syncIndex(v uint8) int {
	if v <= 2 {
		return int(v)
	}
	return syncOther
}

// syncLocked сообщает, означает ли значение синхронизацию: 1, 2 или
// идентификатор локального источника 5…254 [05, 1.3]. 0 — нет
// синхронизации, 3, 4, 255 — резерв.
func syncLocked(v uint8) bool {
	return v == 1 || v == 2 || (v >= 5 && v <= 254)
}

// syncFlags — направление смены smpSynch: синхронизированное значение → 0
// — потеря, 0 → синхронизированное — восстановление; остальные смены
// (1 ↔ 2, 1 ↔ 5…254) без флага. Резервные значения до SYNC_CHANGE не
// доходят (onFrame).
func syncFlags(before, after uint8) EventFlags {
	switch {
	case after == 0 && syncLocked(before):
		return FlagSyncLost
	case before == 0 && syncLocked(after):
		return FlagSyncRestored
	default:
		return 0
	}
}

// onFrame вызывается на каждый кадр потока после группы «время»; tr.Prev
// может быть nil (первый кадр). Смена ищется между соседними ASDU потока,
// в том числе внутри кадра. Резервные значения 3, 4, 255 [05, 1.3] дают
// SMPSYNCH_RESERVED (identity.go), а не SYNC_CHANGE: значение сравнивается
// с последним нерезервным, так что 1 → 3 → 1 смены не даёт, а 1 → 3 → 0 —
// SYNC_CHANGE 1 → 0 на переходе к 0 (одно явление — одно событие). У
// объединённого потока событий нет: smpSynch — свойство источника, смена
// уже видна в каждой LAN; метрики ведутся.
func (y *syncStream) onFrame(e *Engine, s *stream, tr *frameTransition) {
	if tr.Prev != nil && tr.Dt > 0 {
		y.time[syncIndex(tr.PrevASDU.SmpSynch)] += tr.Dt
	}
	var last uint8 // ASDUs не пуст
	for k := range tr.ASDUs {
		cur := tr.ASDUs[k].SmpSynch
		last = cur
		if !y.has {
			y.first, y.has = cur, true
		}
		if smpSynchReserved(cur) {
			continue
		}
		if y.hasKnown && y.known != cur {
			y.changes++
			if !s.combined {
				from := tr.Prev
				if k > 0 {
					from = nil // смена внутри кадра Cur
				}
				ev := s.event(CodeSyncChange, from, tr.Cur)
				ev.Before, ev.After = int64(y.known), int64(cur)
				ev.Flags = syncFlags(y.known, cur)
				e.emit(&ev)
			}
		}
		y.known, y.hasKnown = cur, true
	}
	y.last = last
}

// syncFinish вызывается в Finish после timingFinish.
func (e *Engine) syncFinish() {}

// fill заполняет метрики группы.
func (y *syncStream) fill(m *SyncMetrics) {
	m.First, m.Last, m.Changes = y.first, y.last, y.changes
	for i, ns := range y.time {
		m.Time[i] = time.Duration(ns)
	}
}
