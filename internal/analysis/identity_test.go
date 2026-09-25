package analysis

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Группа «конфигурация и идентификация» [02, 3.2, 3.4 P1]: CONFREV_CHANGE,
// SIMULATION, SMPSYNCH_RESERVED, VLAN_MISSING, VLAN_PRIORITY, APPID_RANGE,
// DST_MAC_BAD, SVID_CONFLICT, MU_ASYNC и IdentityMetrics.

// identWant — ожидаемое событие группы.
type identWant struct {
	code          Code
	svID          string // "" — событие файла
	src           Source
	sev           Severity
	start, end    uint64 // кадры; 0 — не проверяются
	before, after int64
	flags         EventFlags
	count         uint32
	msg           string // подстрока текста
}

// checkIdent сверяет события кодов из want (по порядку результата)
// и проверяет, что других кодов нет, кроме extra.
func checkIdent(t *testing.T, res *Result, want []identWant, extra ...Code) {
	t.Helper()
	codes := slices.Clone(extra)
	for _, w := range want {
		codes = append(codes, w.code)
	}
	wantCodes(t, res, codes...)
	var got []Event
	for i := range res.Events {
		if ev := &res.Events[i]; !slices.Contains(extra, ev.Code) {
			got = append(got, *ev)
		}
	}
	if len(got) != len(want) {
		for i := range got {
			t.Logf("  %s", mxDescribe(&got[i]))
		}
		t.Fatalf("событий %d, ожидается %d", len(got), len(want))
	}
	for i, w := range want {
		ev := &got[i]
		count := w.count
		if count == 0 {
			count = 1
		}
		ok := ev.Code == w.code && ev.Stream.SvID == w.svID && ev.Source == w.src &&
			ev.Severity == w.sev && ev.Before == w.before && ev.After == w.after &&
			ev.Flags == w.flags && ev.Count == count &&
			(w.start == 0 || ev.StartFrame == w.start && ev.EndFrame == w.end)
		if !ok {
			t.Errorf("событие %d: %s, ожидается %+v", i, mxDescribe(ev), w)
		}
		if msg := ev.Message(); !strings.Contains(msg, w.msg) {
			t.Errorf("событие %d: текст %q, нет %q", i, msg, w.msg)
		}
	}
}

func identW(code Code, svID string, src Source) identWant {
	return identWant{code: code, svID: svID, src: src, sev: code.DefaultSeverity()}
}

func (w identWant) frames(a, b uint64) identWant     { w.start, w.end = a, b; return w }
func (w identWant) vals(b, a int64) identWant        { w.before, w.after = b, a; return w }
func (w identWant) text(s string) identWant          { w.msg = s; return w }
func (w identWant) times(n uint32) identWant         { w.count = n; return w }
func (w identWant) withFlags(f EventFlags) identWant { w.flags = f; return w }
func (w identWant) severity(s Severity) identWant    { w.sev = s; return w }

var sFile0 = Source{0, LANNone}

func confRevDefect(at, v int) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectConfRev, At: at, Value: v}
}

// TestConfRevChange: смена confRev — CONFREV_CHANGE (W) со значениями до
// и после; смены агрегирует приёмник [02, 3.4].
func TestConfRevChange(t *testing.T) {
	tests := []struct {
		name    string
		defects []svtest.Defect
		want    []identWant
		changes uint64
	}{
		{name: "без смен"},
		{
			name:    "1 → 2",
			defects: []svtest.Defect{confRevDefect(5000, 2)},
			want: []identWant{identW(CodeConfRevChange, "AMU1", sFile0).frames(5000, 5001).vals(1, 2).
				text("смена confRev 1 → 2")},
			changes: 1,
		},
		{
			name:    "в прогреве: кадр 10",
			defects: []svtest.Defect{confRevDefect(10, 3)},
			want:    []identWant{identW(CodeConfRevChange, "AMU1", sFile0).frames(10, 11).vals(1, 3)},
			changes: 1,
		},
		{
			// Две смены — один интервал: до — у первой, после — у последней.
			name:    "1 → 2 → 3: интервал",
			defects: []svtest.Defect{confRevDefect(3000, 2), confRevDefect(6000, 3)},
			want: []identWant{identW(CodeConfRevChange, "AMU1", sFile0).frames(3000, 6001).vals(1, 3).
				times(2).text("смена confRev 1 → 3 — 2 раза с ")},
			changes: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(leStream("AMU1", macA, 8000), tt.defects...))
			checkIdent(t, res, tt.want)
			if m := mustStream(t, res, "AMU1", sFile0).Identity; m.ConfRevChanges != tt.changes {
				t.Errorf("смен confRev %d, ожидается %d", m.ConfRevChanges, tt.changes)
			}
		})
	}
}

// TestConfRevChangePRP: смена видна в каждой LAN, объединённый поток
// событие не дублирует.
func TestConfRevChangePRP(t *testing.T) {
	eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 8000), confRevDefect(5000, 2)))
	res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1"}, eth0, eth1)
	checkIdent(t, res, []identWant{
		identW(CodeConfRevChange, "AMU1", Source{0, LANA}).frames(5000, 5001).vals(1, 2),
		identW(CodeConfRevChange, "AMU1", Source{1, LANB}).frames(5000, 5001).vals(1, 2),
	})
	if m := mustStream(t, res, "AMU1", sComb).Identity; m.ConfRevChanges != 1 {
		t.Errorf("объединённый поток: смен confRev %d, ожидается 1", m.ConfRevChanges)
	}
}

// setSimulate выставляет бит Simulate (бит 15 Reserved1 [05, 1.1])
// в кадрах [from, to) с одним тегом VLAN.
func setSimulate(pkts []svtest.Packet, from, to int) []svtest.Packet {
	const reserved1 = 12 + 4 + 2 + 4 // MAC, VLAN, EtherType, APPID и Length
	out := slices.Clone(pkts)
	for i := from; i < to; i++ {
		out[i].Data = slices.Clone(out[i].Data)
		out[i].Data[reserved1] |= 0x80
	}
	return out
}

// TestSimulation: SIMULATION (W) — при появлении бита Simulate; число
// кадров с битом — в метриках [02, 3.4].
func TestSimulation(t *testing.T) {
	base := svtest.Generate(leStream("AMU1", macA, 8000))
	all := leStream("AMU1", macA, 8000)
	all.Template = &svtest.Frame{Simulate: true}
	tests := []struct {
		name   string
		pkts   []svtest.Packet
		want   []identWant
		frames uint64
	}{
		{name: "без бита", pkts: base},
		{
			name: "кадры 3000–3099",
			pkts: setSimulate(base, 3000, 3100),
			want: []identWant{identW(CodeSimulation, "AMU1", sFile0).frames(3001, 3001).vals(0, 1).
				text("выставлен бит Simulate")},
			frames: 100,
		},
		{
			// Два появления — один интервал приёмника.
			name: "два появления",
			pkts: setSimulate(setSimulate(base, 3000, 3100), 5000, 5010),
			want: []identWant{identW(CodeSimulation, "AMU1", sFile0).frames(3001, 5001).vals(0, 1).
				times(2)},
			frames: 110,
		},
		{
			name:   "весь поток",
			pkts:   svtest.Generate(all),
			want:   []identWant{identW(CodeSimulation, "AMU1", sFile0).frames(1, 1).vals(0, 1)},
			frames: 8000,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts)
			checkIdent(t, res, tt.want)
			if m := mustStream(t, res, "AMU1", sFile0).Identity; m.SimulateFrames != tt.frames {
				t.Errorf("кадров с Simulate %d, ожидается %d", m.SimulateFrames, tt.frames)
			}
		})
	}
}

// TestSmpSynchReserved: smpSynch 3, 4, 255 — SMPSYNCH_RESERVED (W) при
// появлении значения; SYNC_CHANGE на него не выдаётся [05, 1.3].
func TestSmpSynchReserved(t *testing.T) {
	tests := []struct {
		name    string
		initial uint8
		defects []svtest.Defect
		want    []identWant
		extra   []Code
		asdus   uint64
	}{
		{
			name: "1 → 3", initial: 1,
			defects: []svtest.Defect{syncDefect(1000, 3)},
			want: []identWant{identW(CodeSmpSynchReserved, "AMU1", sFile0).frames(1000, 1001).vals(1, 3).
				text("зарезервированное значение smpSynch 3 (было 1)")},
			asdus: 4000,
		},
		{
			name: "255 с начала", initial: 255,
			want: []identWant{identW(CodeSmpSynchReserved, "AMU1", sFile0).frames(1, 1).vals(-1, 255).
				text("зарезервированное значение smpSynch 255")},
			asdus: 5000,
		},
		{
			// Смена резервного значения — новое появление; интервал
			// приёмника.
			name: "1 → 3 → 4", initial: 1,
			defects: []svtest.Defect{syncDefect(1000, 3), syncDefect(2000, 4)},
			want: []identWant{identW(CodeSmpSynchReserved, "AMU1", sFile0).frames(1000, 2001).vals(1, 4).
				times(2)},
			asdus: 4000,
		},
		{
			name: "1 → 4 → 0: потеря 1 → 0", initial: 1,
			defects: []svtest.Defect{syncDefect(1000, 4), syncDefect(2000, 0)},
			want:    []identWant{identW(CodeSmpSynchReserved, "AMU1", sFile0).frames(1000, 1001).vals(1, 4)},
			extra:   []Code{CodeSyncChange},
			asdus:   1000,
		},
		{name: "локальный источник 5 — не резерв", initial: 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := leStream("AMU1", macA, 5000)
			c.SmpSynch = tt.initial
			res := run(t, DefaultConfig(), svtest.Generate(c, tt.defects...))
			checkIdent(t, res, tt.want, tt.extra...)
			if m := mustStream(t, res, "AMU1", sFile0).Identity; m.SmpSynchReserved != tt.asdus {
				t.Errorf("ASDU с резервным smpSynch %d, ожидается %d", m.SmpSynchReserved, tt.asdus)
			}
		})
	}
}

// TestKeyChecks: VLAN_MISSING, APPID_RANGE, DST_MAC_BAD — одно событие на
// поток (источник) с первым и последним кадром потока [02, 3.4].
func TestKeyChecks(t *testing.T) {
	with := func(svID string, src svtest.MAC, f func(c *svtest.StreamConfig)) svtest.StreamConfig {
		c := leStream(svID, src, 100)
		f(&c)
		return c
	}
	macC := svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xC0}
	tests := []struct {
		name    string
		streams []svtest.StreamConfig
		want    []identWant
	}{
		{
			name: "допустимые APPID 0x4000 и 0x7FFF, dst 01:0c:cd:04:12:34",
			streams: []svtest.StreamConfig{
				leStream("AMU1", macA, 100),
				with("AMU2", macB, func(c *svtest.StreamConfig) { c.APPID = 0x7FFF }),
				with("AMU3", macC, func(c *svtest.StreamConfig) { c.Dst = svtest.MAC{1, 0x0C, 0xCD, 4, 0x12, 0x34} }),
			},
		},
		{
			name: "без тега 802.1Q",
			streams: []svtest.StreamConfig{
				with("AMU1", macA, func(c *svtest.StreamConfig) { c.VLANs = nil }),
				leStream("AMU2", macB, 100),
			},
			want: []identWant{identW(CodeVLANMissing, "AMU1", sFile0).frames(1, 199).text("без тега 802.1Q")},
		},
		{
			name: "APPID 0x3FFF и 0x8000",
			streams: []svtest.StreamConfig{
				with("AMU1", macA, func(c *svtest.StreamConfig) { c.APPID = 0x3FFF }),
				with("AMU2", macB, func(c *svtest.StreamConfig) { c.APPID = 0x8000 }),
			},
			want: []identWant{
				identW(CodeAPPIDRange, "AMU1", sFile0).frames(1, 199).vals(0x3FFF, 0).
					text("APPID 0x3FFF вне диапазона 0x4000–0x7FFF"),
				identW(CodeAPPIDRange, "AMU2", sFile0).frames(2, 200).vals(0x8000, 0),
			},
		},
		{
			// E — не групповой (бит I/G = 0), даже вне 01-0C-CD-04;
			// W — групповой вне 01-0C-CD-04-* (здесь GOOSE 01-0C-CD-01).
			name: "dst не групповой и вне 01-0C-CD-04",
			streams: []svtest.StreamConfig{
				with("AMU1", macA, func(c *svtest.StreamConfig) { c.Dst = svtest.MAC{0, 0x0C, 0xCD, 4, 0, 1} }),
				with("AMU2", macB, func(c *svtest.StreamConfig) { c.Dst = svtest.MAC{1, 0x0C, 0xCD, 1, 0, 1} }),
			},
			want: []identWant{
				identW(CodeDstMACBad, "AMU1", sFile0).severity(Error).frames(1, 199).vals(0x000CCD040001, 0).
					text("MAC назначения 00:0c:cd:04:00:01 не групповой (бит I/G = 0)"),
				identW(CodeDstMACBad, "AMU2", sFile0).frames(2, 200).vals(0x010CCD010001, 0).
					text("MAC назначения 01:0c:cd:01:00:01 вне диапазона"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pkts [][]svtest.Packet
			for _, c := range tt.streams {
				pkts = append(pkts, svtest.Generate(c))
			}
			checkIdent(t, run(t, DefaultConfig(), svtest.Mix(pkts...)), tt.want)
		})
	}
}

// TestKeyChecksPRP: событие ключа — в каждом источнике (eth0, eth1,
// prp0), не в объединённом потоке.
func TestKeyChecksPRP(t *testing.T) {
	c := svtest.StreamLE("AMU1", 100)
	c.VLANs = nil
	eth0, eth1, prp0 := svtest.SplitPRP(svtest.Generate(c))
	res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1", "prp0"}, eth0, eth1, prp0)
	checkIdent(t, res, []identWant{
		identW(CodeVLANMissing, "AMU1", Source{0, LANA}).frames(1, 100),
		identW(CodeVLANMissing, "AMU1", Source{1, LANB}).frames(1, 100),
		identW(CodeVLANMissing, "AMU1", Source{2, LANNone}).frames(1, 100),
	})
}

// TestVLANPriority: VLAN_PRIORITY (I) — одно событие на файл со списком
// значений priority ≠ ожидаемому и числом потоков [PLAN, уточнения п. 18].
func TestVLANPriority(t *testing.T) {
	prio := func(i, p int) []svtest.Packet {
		c := leStream("AMU"+string(rune('1'+i)), svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, byte(i)}, 100)
		if p < 0 {
			c.VLANs = nil
		} else {
			c.VLANs = []svtest.VLAN{{Priority: uint8(p), VID: 2}} //nolint:gosec // 0…7
		}
		return svtest.Generate(c)
	}
	// packed — счётчики по priority, как Event.Before.
	packed := func(counts map[int]int) int64 {
		var v int64
		for p, n := range counts {
			v |= int64(n) << (8 * p)
		}
		return v
	}
	file0 := identW(CodeVLANPriority, "", sFile0)
	tests := []struct {
		name  string
		cfg   func(c *Config)
		files [][]svtest.Packet
		want  []identWant
	}{
		{name: "priority 4 — норма", files: [][]svtest.Packet{svtest.Mix(prio(0, 4), prio(1, 4))}},
		{
			name:  "priority 6 у 3 потоков, 7 у 1, 4 и без тега не считаются",
			files: [][]svtest.Packet{svtest.Mix(prio(0, 6), prio(1, 6), prio(2, 7), prio(3, 6), prio(4, 4), prio(5, -1))},
			want: []identWant{
				file0.vals(packed(map[int]int{6: 3, 7: 1}), 4).
					text("priority 6 у 3 потоков, 7 у 1 потока, ожидается 4"),
				identW(CodeVLANMissing, "AMU6", sFile0),
			},
		},
		{
			name:  "ожидается 6 (конфиг)",
			cfg:   func(c *Config) { c.VLANPriority = 6 },
			files: [][]svtest.Packet{svtest.Mix(prio(0, 6), prio(1, 7), prio(2, 4))},
			want: []identWant{file0.frames(2, 299).vals(packed(map[int]int{4: 1, 7: 1}), 6).
				text("priority 4 у 1 потока, 7 у 1 потока, ожидается 6")},
		},
		{
			name:  "по событию на файл",
			files: [][]svtest.Packet{prio(0, 6), prio(1, 7)},
			want: []identWant{
				file0.frames(1, 100).vals(packed(map[int]int{6: 1}), 4).text("priority 6 у 1 потока, ожидается 4"),
				identW(CodeVLANPriority, "", Source{1, LANNone}).frames(1, 100).vals(packed(map[int]int{7: 1}), 4),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			if tt.cfg != nil {
				tt.cfg(&cfg)
			}
			checkIdent(t, run(t, cfg, tt.files...), tt.want)
		})
	}

	// Обе LAN в одном файле: ключ считается один раз.
	t.Run("LAN A и B в одном файле", func(t *testing.T) {
		c := svtest.StreamLE("AMU1", 100)
		c.VLANs = []svtest.VLAN{{Priority: 6, VID: 2}}
		checkIdent(t, run(t, DefaultConfig(), svtest.Generate(c)), []identWant{
			// Кадры — потока LAN A (первого источника ключа).
			file0.frames(1, 199).vals(packed(map[int]int{6: 1}), 4).text("priority 6 у 1 потока"),
		})
	})
}

// TestSvIDConflict: SVID_CONFLICT (W) — одинаковый svID от разных src MAC
// или одинаковая пара (svID, src MAC) с разными APPID/VLAN в файле
// [02, 3.2]; совпадение APPID и dst у разных потоков и источники одного
// захвата — не конфликт.
func TestSvIDConflict(t *testing.T) {
	with := func(svID string, src svtest.MAC, f func(c *svtest.StreamConfig)) []svtest.Packet {
		c := leStream(svID, src, 100)
		if f != nil {
			f(&c)
		}
		return svtest.Generate(c)
	}
	tests := []struct {
		name string
		pkts []svtest.Packet
		want []identWant
	}{
		{
			name: "разные svID, общие APPID, dst и src MAC",
			pkts: svtest.Mix(with("AME7", macA, nil), with("AME8", macA, nil), with("AMU1", macB, nil)),
		},
		{
			name: "один svID, разные dst — не конфликт",
			pkts: svtest.Mix(with("AMU1", macA, nil), with("AMU1", macA, func(c *svtest.StreamConfig) {
				c.Dst = svtest.MAC{1, 0x0C, 0xCD, 4, 0, 1}
			})),
		},
		{
			name: "svID от двух src MAC",
			pkts: svtest.Mix(with("AMU1", macA, nil), with("AMU1", macB, nil)),
			want: []identWant{identW(CodeSvIDConflict, "AMU1", sFile0).frames(2, 200).
				vals(macValue(macA), macValue(macB)).
				text(`svID "AMU1" от разных src MAC: 9c:d3:32:00:a6:b8 и 9c:d3:32:00:a6:bc`)},
		},
		{
			name: "svID и src MAC с другим APPID",
			pkts: svtest.Mix(with("AMU1", macA, nil), with("AMU1", macA, func(c *svtest.StreamConfig) { c.APPID = 0x4001 })),
			want: []identWant{identW(CodeSvIDConflict, "AMU1", sFile0).frames(2, 200).
				vals(0x4000<<16|2, 0x4001<<16|2).withFlags(FlagAPPIDVLANConflict).
				text("с разными APPID/VLAN: APPID 0x4000 VLAN 2 и APPID 0x4001 VLAN 2")},
		},
		{
			name: "svID и src MAC без тега VLAN",
			pkts: svtest.Mix(with("AMU1", macA, nil), with("AMU1", macA, func(c *svtest.StreamConfig) { c.VLANs = nil })),
			want: []identWant{
				identW(CodeVLANMissing, "AMU1", sFile0).frames(2, 200),
				identW(CodeSvIDConflict, "AMU1", sFile0).frames(2, 200).
					vals(0x4000<<16|2, 0x4000<<16|int64(NoVLAN)).withFlags(FlagAPPIDVLANConflict).
					text("APPID 0x4000 VLAN 2 и APPID 0x4000 без VLAN"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkIdent(t, run(t, DefaultConfig(), tt.pkts), tt.want)
		})
	}

	// eth0, eth1 и prp0 одного MU — источники одного захвата: не конфликт,
	// даже если в prp0 другой VLAN.
	t.Run("eth0, eth1, prp0 одного MU", func(t *testing.T) {
		eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 100)))
		lre := svtest.StreamLE("AMU1", 100)
		lre.PRP = nil
		lre.VLANs = []svtest.VLAN{{Priority: testPriority, VID: 7}}
		res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1", "prp0"}, eth0, eth1, svtest.Generate(lre))
		checkIdent(t, res, nil)
	})
	// Разные src MAC в разных файлах — разные источники, не конфликт.
	t.Run("svID от разных MAC в разных файлах", func(t *testing.T) {
		checkIdent(t, run(t, DefaultConfig(), with("AMU1", macA, nil), with("AMU1", macB, nil)), nil)
	})
}

// gmStream — поток svID с gmIdentity gm при smpSynch sync.
func gmStream(svID string, src svtest.MAC, sync uint8, gm uint64) svtest.StreamConfig {
	c := leStream(svID, src, 8000)
	c.SmpSynch = sync
	id := binary.BigEndian.AppendUint64(nil, gm)
	c.Template = &svtest.Frame{ASDUs: []svtest.ASDU{{GmIdentity: id}}}
	return c
}

// patchGm заменяет gmIdentity кадров [from, to) на gm.
func patchGm(t *testing.T, pkts []svtest.Packet, from, to int, gm uint64) []svtest.Packet {
	t.Helper()
	out := slices.Clone(pkts)
	for i := from; i < to; i++ {
		d := slices.Clone(out[i].Data)
		k := bytes.Index(d, []byte{0x89, 0x08})
		if k < 0 {
			t.Fatal("в кадре нет gmIdentity")
		}
		binary.BigEndian.PutUint64(d[k+2:], gm)
		out[i].Data = d
	}
	return out
}

// TestMUAsync: MU_ASYNC (E) — потоки при smpSynch = 2 с gmIdentity,
// отличным от gmIdentity большинства [PLAN, уточнения п. 16].
func TestMUAsync(t *testing.T) {
	const gmA, gmB = 0x001B19FFFE000001, 0x001B19FFFE000002
	mac := func(i int) svtest.MAC { return svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, byte(i)} }
	gen := func(i int, sync uint8, gm uint64) []svtest.Packet {
		return svtest.Generate(gmStream("AMU"+string(rune('1'+i)), mac(i), sync, gm))
	}
	tests := []struct {
		name string
		pkts []svtest.Packet
		want []identWant
		gms  map[string][]GmIdentity
	}{
		{
			name: "один grandmaster",
			pkts: svtest.Mix(gen(0, 2, gmA), gen(1, 2, gmA)),
			gms:  map[string][]GmIdentity{"AMU1": {gmA}, "AMU2": {gmA}},
		},
		{
			name: "3 от A, 1 от B",
			pkts: svtest.Mix(gen(0, 2, gmA), gen(1, 2, gmA), gen(2, 2, gmB), gen(3, 2, gmA)),
			want: []identWant{identW(CodeMUAsync, "AMU3", sFile0).frames(3, 31999).vals(gmB, gmA).
				text("MU синхронизирован от grandmaster 00:1b:19:ff:fe:00:00:02, большинство потоков — от 00:1b:19:ff:fe:00:00:01")},
			gms: map[string][]GmIdentity{"AMU3": {gmB}},
		},
		{
			name: "smpSynch = 1 — gmIdentity не сравнивается",
			pkts: svtest.Mix(gen(0, 2, gmA), gen(1, 1, gmB)),
			gms:  map[string][]GmIdentity{"AMU1": {gmA}, "AMU2": {}},
		},
		{
			// Поровну — большинство у появившегося раньше.
			name: "1 : 1",
			pkts: svtest.Mix(gen(0, 2, gmA), gen(1, 2, gmB)),
			want: []identWant{identW(CodeMUAsync, "AMU2", sFile0).frames(2, 16000).vals(gmB, gmA)},
		},
		{
			// Смена grandmaster у одного MU: событие на участке с B.
			name: "смена A → B у одного из трёх",
			pkts: svtest.Mix(gen(0, 2, gmA), gen(1, 2, gmA),
				patchGm(t, gen(2, 2, gmA), 6000, 8000, gmB)),
			want: []identWant{identW(CodeMUAsync, "AMU3", sFile0).frames(18003, 24000).vals(gmB, gmA)},
			gms:  map[string][]GmIdentity{"AMU3": {gmA, gmB}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.pkts)
			checkIdent(t, res, tt.want)
			for svID, want := range tt.gms {
				if got := mustStream(t, res, svID, sFile0).Identity.GmIdentities; !slices.Equal(got, want) {
					t.Errorf("%s: gmIdentity %v, ожидается %v", svID, got, want)
				}
			}
		})
	}

	// Пара eth0/eth1: событие в каждой LAN, ключ считается один раз.
	t.Run("eth0 + eth1", func(t *testing.T) {
		all := make([][]svtest.Packet, 0, 3)
		for i, gm := range []uint64{gmA, gmA, gmB} {
			c := gmStream("AMU"+string(rune('1'+i)), mac(i), 2, gm)
			c.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA, svtest.LanB}}
			all = append(all, svtest.Generate(c))
		}
		eth0, eth1, _ := svtest.SplitPRP(svtest.Mix(all...))
		res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1"}, eth0, eth1)
		checkIdent(t, res, []identWant{
			identW(CodeMUAsync, "AMU3", Source{0, LANA}).vals(gmB, gmA),
			identW(CodeMUAsync, "AMU3", Source{1, LANB}).vals(gmB, gmA),
		})
	})
}

func TestGmIdentityString(t *testing.T) {
	if s := GmIdentity(0x001B19FFFE000001).String(); s != "00:1b:19:ff:fe:00:00:01" {
		t.Errorf("GmIdentity %q", s)
	}
	if m := MACValue(macValue(macA)); m != macA {
		t.Errorf("MACValue %x", m)
	}
}
