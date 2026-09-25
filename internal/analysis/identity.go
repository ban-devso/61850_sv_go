package analysis

import (
	"bytes"
	"encoding/binary"
	"slices"
)

// Группа «конфигурация и идентификация» [02, 3.2, 3.4 P1]: CONFREV_CHANGE,
// SIMULATION, SMPSYNCH_RESERVED, VLAN_MISSING, VLAN_PRIORITY, APPID_RANGE,
// DST_MAC_BAD, SVID_CONFLICT, MU_ASYNC. Файл принадлежит группе, тексты —
// event_text_identity.go. У объединённого потока A+B событий нет (emit):
// он повторяет потоки LAN; метрики ведутся.
//
// Правила:
//
//   - CONFREV_CHANGE (W): confRev соседних ASDU потока различается (внутри
//     кадра и между кадрами) [05, 12.3]; смены агрегирует приёмник. Смена
//     размера seqData вместе с confRev — только CONFREV_CHANGE:
//     DATASET_SIZE_CHANGE — смена без смены confRev [02, 3.4].
//   - SIMULATION (W): кадр с битом 15 Reserved1 [05, 1.1], если у
//     предыдущего кадра потока бита не было или кадр первый (появление
//     бита); число кадров с битом — IdentityMetrics.SimulateFrames.
//   - SMPSYNCH_RESERVED (W): smpSynch ASDU — 3, 4 или 255 [05, 1.3]
//     и отличается от smpSynch предыдущего ASDU потока (или ASDU первый).
//     SYNC_CHANGE на резервные значения не выдаётся (одно явление — одно
//     событие): sync.go сравнивает только нерезервные значения, поэтому
//     1 → 3 → 1 — одно событие SMPSYNCH_RESERVED, а 1 → 3 → 0 —
//     SMPSYNCH_RESERVED и SYNC_CHANGE 1 → 0 (потеря).
//   - VLAN_MISSING (W), APPID_RANGE (W), DST_MAC_BAD (E/W) — свойства
//     ключа потока, одно событие на поток (источник) с первым и последним
//     кадром потока. APPID — вне 0x4000–0x7FFF (вторичный источник
//     [05, 1.1]). DST_MAC_BAD: E — бит I/G = 0 (адрес не групповой), W —
//     групповой вне 01-0C-CD-04-* [05, 1.1], [05, 12.3].
//   - VLAN_PRIORITY (I) — одно событие на файл [PLAN, уточнения п. 18]:
//     priority первого кадра каждого ключа потока файла ≠
//     Config.VLANPriority; число потоков по каждому значению — в событии.
//     Ключ, встреченный в обеих LAN файла, считается один раз.
//   - SVID_CONFLICT (W) [02, 3.2] — в пределах файла: вариант ключа с
//     svID, уже встречавшимся в файле от другого src MAC, или с той же
//     парой (svID, src MAC), но другими APPID или VLAN ID. Разные dst MAC
//     и совпадение APPID или dst MAC у разных потоков — не конфликт.
//     Источники одного захвата (eth0, eth1, prp0 одного MU) между собой не
//     сравниваются. Событие — на поток варианта (первый источник ключа
//     в файле), в Finish.
//   - MU_ASYNC (E) — только по gmIdentity [PLAN, уточнения п. 16]: по
//     ASDU с smpSynch = 2 и полем gmIdentity по всему захвату. Если
//     значений больше одного, событие получает каждый поток (источник) на
//     каждом gmIdentity, отличном от gmIdentity большинства ключей потоков
//     (при равенстве — появившегося раньше). Разные группы φ остаются
//     SMPCNT0_PHASE.

// Диапазоны и значения [05, 1.1], [05, 1.3].
const (
	// appidMin и appidMax — диапазон APPID SV (вторичный источник [05, 1.1]).
	appidMin = 0x4000
	appidMax = 0x7FFF
	// maxVLANPriority — наибольший priority 802.1Q (3 бита).
	maxVLANPriority = 7
	// GmIdentityMax — лимит различных gmIdentity в метриках потока.
	GmIdentityMax = 8
)

// svDstPrefix — начало групповых адресов SV 9-2LE 01-0C-CD-04-xx-xx
// [05, 1.1].
var svDstPrefix = []byte{0x01, 0x0C, 0xCD, 0x04}

// smpSynchReserved сообщает, что значение smpSynch зарезервировано: 3, 4,
// 255 [05, 1.3].
func smpSynchReserved(v uint8) bool { return v == 3 || v == 4 || v == 255 }

// GmIdentity — идентификатор grandmaster PTP (EUI-64) [05, 4].
type GmIdentity uint64

// String — байты EUI-64 через двоеточие: «00:1b:19:ff:fe:00:00:01».
func (g GmIdentity) String() string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(g))
	return hexColon(b[:])
}

// MarshalText — GmIdentity строкой, как String (JSON).
func (g GmIdentity) MarshalText() ([]byte, error) { return []byte(g.String()), nil }

// hexColon форматирует байты как «01:0c:cd:04:00:00».
func hexColon(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 3*len(b))
	for i, x := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[x>>4], hex[x&0xF])
	}
	return string(out)
}

// macValue — MAC как 48-битное число (значения Before/After событий).
func macValue(m [6]byte) int64 {
	var b [8]byte
	copy(b[2:], m[:])
	return int64(binary.BigEndian.Uint64(b[:])) //nolint:gosec // 48 бит
}

// MACValue возвращает MAC из значения события (macValue).
func MACValue(v int64) [6]byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v)) //nolint:gosec // 48 бит
	var m [6]byte
	copy(m[:], b[2:])
	return m
}

// appidVID — APPID и VLAN ID ключа одним числом (SVID_CONFLICT).
func appidVID(k *StreamKey) int64 { return int64(k.APPID)<<16 | int64(k.VID) }

// ConflictAPPIDVLAN разбирает значение SVID_CONFLICT с
// FlagAPPIDVLANConflict: APPID и VLAN ID (NoVLAN — без тега).
func ConflictAPPIDVLAN(v int64) (appid, vid uint16) {
	return uint16(v >> 16), uint16(v) //nolint:gosec // упаковано appidVID
}

// PriorityCounts возвращает число потоков по значениям priority 0…7
// события VLAN_PRIORITY (Before). Счётчик ограничен 255.
func (e *Event) PriorityCounts() [maxVLANPriority + 1]int {
	var out [maxVLANPriority + 1]int
	for p := range out {
		out[p] = int(uint64(e.Before) >> (8 * p) & 0xFF) //nolint:gosec // упаковано vlanPriority
	}
	return out
}

// identStream — состояние группы на уровне потока.
type identStream struct {
	// has — поток прошёл dispatch; firstNum и lastNum — первый и последний
	// кадр потока.
	has               bool
	firstNum, lastNum uint64
	// sim — бит Simulate у предыдущего кадра.
	sim bool
	m   IdentityMetrics
	// gms — gmIdentity при smpSynch = 2 по порядку появления (до
	// GmIdentityMax); gmCur — индекс последнего + 1, 0 — нет.
	gms   []gmSpan
	gmCur int
}

// gmSpan — участок потока с одним gmIdentity при smpSynch = 2.
type gmSpan struct {
	id                GmIdentity
	firstNum, lastNum uint64
	firstTS, lastTS   int64
}

// IdentityMetrics — метрики группы в StreamMetrics.Identity [02, 3.5].
type IdentityMetrics struct {
	// SimulateFrames — кадров с битом Simulate [05, 1.1].
	SimulateFrames uint64 `json:"simulate_frames"`
	// ConfRevChanges — смен confRev (событий CONFREV_CHANGE до агрегации).
	ConfRevChanges uint64 `json:"confrev_changes"`
	// SmpSynchReserved — ASDU с резервным smpSynch 3, 4, 255 [05, 1.3].
	SmpSynchReserved uint64 `json:"smpsynch_reserved"`
	// GmIdentities — различные gmIdentity ASDU с smpSynch = 2 по порядку
	// появления, не больше GmIdentityMax; GmTruncated — были и другие.
	GmIdentities []GmIdentity `json:"gm_identities"`
	GmTruncated  bool         `json:"gm_truncated"`
}

// onFrame вызывается на каждый кадр потока последним детектором dispatch;
// tr.Prev может быть nil (первый кадр).
func (d *identStream) onFrame(e *Engine, s *stream, tr *frameTransition) {
	cur := tr.Cur
	if !d.has {
		d.has, d.firstNum = true, cur.Num
	}
	d.lastNum = cur.Num
	if cur.Simulate {
		d.m.SimulateFrames++
		if !d.sim {
			ev := s.event(CodeSimulation, nil, cur)
			ev.After = 1
			e.emit(&ev)
		}
	}
	d.sim = cur.Simulate

	prev := tr.PrevASDU
	for k := range tr.ASDUs {
		a := &tr.ASDUs[k]
		from := tr.Prev
		if k > 0 {
			from = nil // переход внутри кадра Cur
		}
		if prev != nil && prev.ConfRev != a.ConfRev {
			d.m.ConfRevChanges++
			ev := s.event(CodeConfRevChange, from, cur)
			ev.Before, ev.After = int64(prev.ConfRev), int64(a.ConfRev)
			e.emit(&ev)
		}
		if smpSynchReserved(a.SmpSynch) {
			d.m.SmpSynchReserved++
			if prev == nil || prev.SmpSynch != a.SmpSynch {
				ev := s.event(CodeSmpSynchReserved, from, cur)
				ev.Before, ev.After = -1, int64(a.SmpSynch)
				if prev != nil {
					ev.Before = int64(prev.SmpSynch)
				}
				e.emit(&ev)
			}
		}
		if a.SmpSynch == 2 && a.Tags.Has(counterTagGmIdentity) {
			d.gm(GmIdentity(a.GmIdentity), cur)
		}
		prev = a
	}
}

// gm учитывает ASDU с gmIdentity id при smpSynch = 2 на кадре fr.
// Аллоцирует только при новом значении.
func (d *identStream) gm(id GmIdentity, fr *frameObs) {
	i := d.gmCur - 1
	if i < 0 || d.gms[i].id != id {
		i = -1
		for j := range d.gms {
			if d.gms[j].id == id {
				i = j
				break
			}
		}
	}
	if i < 0 {
		if len(d.gms) >= GmIdentityMax {
			d.m.GmTruncated = true
			d.gmCur = 0
			return
		}
		d.gms = append(d.gms, gmSpan{id: id, firstNum: fr.Num, firstTS: fr.TS})
		i = len(d.gms) - 1
	}
	g := &d.gms[i]
	g.lastNum, g.lastTS = fr.Num, fr.TS
	d.gmCur = i + 1
}

// fill заполняет метрики группы.
func (d *identStream) fill(m *IdentityMetrics) {
	*m = d.m
	m.GmIdentities = make([]GmIdentity, len(d.gms))
	for i := range d.gms {
		m.GmIdentities[i] = d.gms[i].id
	}
}

// identEvent строит событие потока s на всём его протяжении.
func (s *stream) identEvent(code Code) Event {
	return Event{
		Stream:     s.key,
		Source:     s.src,
		FrameFile:  s.src.File,
		FrameLAN:   s.src.LAN,
		Code:       code,
		Severity:   code.DefaultSeverity(),
		StartFrame: s.ident.firstNum, EndFrame: s.ident.lastNum,
		StartTS: s.firstTS, EndTS: s.lastTS,
		Count: 1,
	}
}

// identFinish вызывается в Finish после syncFinish: события ключей
// потоков, файлов и захвата.
func (e *Engine) identFinish() {
	for _, s := range e.order {
		if !s.combined && s.ident.has {
			e.identKey(s)
		}
	}
	for _, fs := range e.files {
		keys := identKeys(fs)
		e.vlanPriority(fs, keys)
		e.svidConflicts(keys)
	}
	e.muAsync()
}

// identKey выдаёт события свойств ключа потока s: VLAN_MISSING,
// APPID_RANGE, DST_MAC_BAD.
func (e *Engine) identKey(s *stream) {
	k := &s.key
	if k.VID == NoVLAN {
		ev := s.identEvent(CodeVLANMissing)
		e.emit(&ev)
	}
	if k.APPID < appidMin || k.APPID > appidMax {
		ev := s.identEvent(CodeAPPIDRange)
		ev.Before = int64(k.APPID)
		e.emit(&ev)
	}
	group := k.Dst[0]&1 != 0
	if !group || !bytes.HasPrefix(k.Dst[:], svDstPrefix) {
		ev := s.identEvent(CodeDstMACBad)
		ev.Before = macValue(k.Dst)
		if !group {
			ev.Severity = Error
		}
		e.emit(&ev)
	}
}

// identKeys возвращает потоки файла с кадрами по одному на ключ (первый
// источник ключа) в порядке создания.
func identKeys(fs *fileState) []*stream {
	out := make([]*stream, 0, len(fs.streams))
next:
	for _, s := range fs.streams {
		if s.combined || !s.ident.has {
			continue
		}
		for _, o := range out {
			if o.ks == s.ks {
				continue next
			}
		}
		out = append(out, s)
	}
	return out
}

// vlanPriority выдаёт VLAN_PRIORITY файла fs по его ключам потоков.
func (e *Engine) vlanPriority(fs *fileState, keys []*stream) {
	want := e.cfg.VLANPriority
	var counts [maxVLANPriority + 1]int
	var first, last *stream
	for _, s := range keys {
		p := int(s.prio)
		if p < 0 || p == want || p > maxVLANPriority {
			continue
		}
		counts[p]++
		if first == nil || s.firstTS < first.firstTS {
			first = s
		}
		if last == nil || s.lastTS > last.lastTS {
			last = s
		}
	}
	if first == nil {
		return
	}
	var packed uint64
	for p, n := range counts {
		packed |= uint64(min(n, 0xFF)) << (8 * p) //nolint:gosec // n ≥ 0
	}
	ev := Event{
		Source:     Source{File: fs.idx},
		FrameFile:  fs.idx,
		Code:       CodeVLANPriority,
		Severity:   CodeVLANPriority.DefaultSeverity(),
		StartFrame: first.ident.firstNum, EndFrame: last.ident.lastNum,
		StartTS: first.firstTS, EndTS: last.lastTS,
		Count:  1,
		Before: int64(packed), //nolint:gosec // упаковка по байтам
		After:  int64(want),
	}
	e.emit(&ev)
}

// svidConflicts выдаёт SVID_CONFLICT по ключам потоков одного файла.
func (e *Engine) svidConflicts(keys []*stream) {
	for i, s := range keys {
		var first, sameSrc *stream
		for _, o := range keys[:i] {
			if o.key.SvID != s.key.SvID {
				continue
			}
			if first == nil {
				first = o
			}
			if sameSrc == nil && o.key.Src == s.key.Src {
				sameSrc = o
			}
		}
		switch {
		case first == nil:
		case sameSrc == nil:
			ev := s.identEvent(CodeSvIDConflict)
			ev.Before, ev.After = macValue(first.key.Src), macValue(s.key.Src)
			e.emit(&ev)
		case sameSrc.key.APPID != s.key.APPID || sameSrc.key.VID != s.key.VID:
			ev := s.identEvent(CodeSvIDConflict)
			ev.Before, ev.After = appidVID(&sameSrc.key), appidVID(&s.key)
			ev.Flags = FlagAPPIDVLANConflict
			e.emit(&ev)
		default:
		}
	}
}

// gmGroup — ключи потоков с одним gmIdentity при smpSynch = 2.
type gmGroup struct {
	id    GmIdentity
	keys  []*keyState
	first int64 // метка первого ASDU с этим gmIdentity
}

// muAsync выдаёт MU_ASYNC по gmIdentity потоков захвата.
func (e *Engine) muAsync() {
	var groups []gmGroup
	for _, s := range e.order {
		if s.combined {
			continue
		}
		for i := range s.ident.gms {
			g := &s.ident.gms[i]
			k := -1
			for j := range groups {
				if groups[j].id == g.id {
					k = j
					break
				}
			}
			if k < 0 {
				groups = append(groups, gmGroup{id: g.id, first: g.firstTS})
				k = len(groups) - 1
			}
			gr := &groups[k]
			gr.first = min(gr.first, g.firstTS)
			if !slices.Contains(gr.keys, s.ks) {
				gr.keys = append(gr.keys, s.ks)
			}
		}
	}
	if len(groups) < 2 {
		return
	}
	major := &groups[0]
	for i := range groups[1:] {
		g := &groups[i+1]
		if len(g.keys) > len(major.keys) || len(g.keys) == len(major.keys) && g.first < major.first {
			major = g
		}
	}
	for _, s := range e.order {
		if s.combined {
			continue
		}
		for i := range s.ident.gms {
			g := &s.ident.gms[i]
			if g.id == major.id {
				continue
			}
			ev := s.identEvent(CodeMUAsync)
			ev.StartFrame, ev.EndFrame = g.firstNum, g.lastNum
			ev.StartTS, ev.EndTS = g.firstTS, g.lastTS
			ev.Before, ev.After = int64(g.id), int64(major.id) //nolint:gosec // EUI-64 битами
			e.emit(&ev)
		}
	}
}
