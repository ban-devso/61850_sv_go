package analysis

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Группа «PRP P1»: роль файла по имени интерфейса, PRP_DUP_LEAK,
// PRP_WRONG_LAN, PRP_LSDU_BAD [PLAN, уточнения п. 8, 17, 19].

func TestIfaceRoleOf(t *testing.T) {
	def := DefaultConfig()
	custom := DefaultConfig()
	custom.IfaceLANA, custom.IfaceLANB, custom.IfaceLRE = "lan1, enp1s0", "lan2", ""
	tests := []struct {
		cfg  *Config
		name string
		want IfaceRole
	}{
		{&def, "eth0", RoleLANA},
		{&def, "eth0_dump_01_48_22_01-11-2022.pcap", RoleLANA},
		{&def, "dumps/eth1_dump_23_36_29_29-10-2022.pcap", RoleLANB},
		{&def, `C:\dumps\prp0_dump_23_36_29_29-10-2022.pcap`, RoleLRE},
		{&def, "ETH1.PCAPNG", RoleLANB},
		{&def, "capture-eth0.pcapng", RoleLANA},
		{&def, "prp0.pcap", RoleLRE},
		{&def, "подстанция_eth1.pcap", RoleLANB},
		{&def, "veth0.pcap", RoleNone},
		{&def, "eth10.pcap", RoleNone},
		{&def, "eth0x.pcap", RoleNone},
		{&def, "xun.pcap", RoleNone},
		{&def, "dump (1).pcap", RoleNone},
		{&def, "file0.pcap", RoleNone},
		{&def, "", RoleNone},
		// Разные роли в имени — самое левое совпадение.
		{&def, "prp0_from_eth0.pcap", RoleLRE},
		{&def, "eth1_vs_eth0.pcap", RoleLANB},
		{&custom, "enp1s0_capture.pcap", RoleLANA},
		{&custom, "lan2.pcap", RoleLANB},
		{&custom, "prp0.pcap", RoleNone},
		{&custom, "eth0.pcap", RoleNone},
	}
	for _, tt := range tests {
		if got := tt.cfg.IfaceRoleOf(tt.name); got != tt.want {
			t.Errorf("%q: роль %s, ожидается %s", tt.name, got, tt.want)
		}
	}
}

func TestParseConfigIface(t *testing.T) {
	c, err := ParseConfig([]byte("iface_lan_a: \"lan1, enp1s0\"\niface_lre: \"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.IfaceLANA != "lan1, enp1s0" || c.IfaceLRE != "" || c.IfaceLANB != "eth1" {
		t.Errorf("конфиг %+v", c)
	}
	for _, tt := range []struct{ yaml, err string }{
		{"iface_lan_a: 5\n", "iface_lan_a: ожидается строка"},
		{"iface_lan_b: [eth1]\n", "iface_lan_b: ожидается строка"},
		{"iface_lan_b: eth0\n", `iface_lan_b: шаблон "eth0" уже задан в iface_lan_a`},
		{"iface_lre: \"prp0, ETH1\"\n", `iface_lre: шаблон "ETH1" уже задан в iface_lan_b`},
		{"iface_lre: \"prp_0\"\n", `iface_lre: шаблон "prp_0" — не слово`},
		{"jitter_common_share: 0\n", "jitter_common_share: 0 вне (0, 1]"},
		{"jitter_common_window: 0s\n", "jitter_common_window: должно быть больше 0"},
		{"jitter_common_min_streams: 0\n", "jitter_common_min_streams: 0 меньше 1"},
	} {
		if _, err := ParseConfig([]byte(tt.yaml)); err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%q: ошибка %v, ожидается с %q", tt.yaml, err, tt.err)
		}
	}
}

// TestFileRole: роль файла — в метриках файла.
func TestFileRole(t *testing.T) {
	pkts := svtest.Generate(svtest.StreamLE("AMU1", 100))
	eth0, eth1, prp0 := svtest.SplitPRP(pkts)
	res := runNamed(t, DefaultConfig(),
		[]string{"eth0_dump_1.pcap", "eth1_dump_1.pcap", "prp0_dump_1.pcap", "x.pcap"},
		eth0, eth1, prp0, prp0)
	for i, want := range []IfaceRole{RoleLANA, RoleLANB, RoleLRE, RoleNone} {
		if got := res.Files[i].Role; got != want {
			t.Errorf("файл %d: роль %s, ожидается %s", i, got, want)
		}
	}
}

// TestPRPDupLeak: дубль в файле выхода LRE — только PRP_DUP_LEAK (W), в других
// файлах — DUPLICATE [PLAN, уточнения п. 17].
func TestPRPDupLeak(t *testing.T) {
	lre := DefaultConfig()
	lre.IfaceLRE = "lre"
	off := DefaultConfig()
	off.IfaceLRE = ""
	dup := svtest.Defect{Kind: svtest.DefectDuplicate, At: 5000}
	plain := svtest.Generate(counterStream8k(), dup)
	withRCT := svtest.FilterLan(svtest.Generate(ethStream("AMU1", macA, 8000), dup), svtest.LanA)
	tests := []struct {
		name string
		cfg  Config
		file string
		pkts []svtest.Packet
		want Code
	}{
		{"prp0", DefaultConfig(), "prp0_dump_23_36_29.pcap", plain, CodePRPDupLeak},
		{"шаблон в конфиге", lre, "lre_dump.pcap", plain, CodePRPDupLeak},
		{"роль LRE выключена", off, "prp0.pcap", plain, CodeDuplicate},
		{"файл без роли", DefaultConfig(), "file0.pcap", plain, CodeDuplicate},
		{"eth0", DefaultConfig(), "eth0.pcap", plain, CodeDuplicate},
		// Кадры с RCT в файле LRE — дубль внутри LAN A.
		{"prp0 с RCT", DefaultConfig(), "prp0.pcap", withRCT, CodeDuplicate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runNamed(t, tt.cfg, []string{tt.file}, tt.pkts)
			wantCodes(t, res, tt.want)
			evs := eventsByCode(res)[tt.want]
			if len(evs) != 1 {
				t.Fatalf("%s: %d событий", tt.want, len(evs))
			}
			ev := &evs[0]
			if ev.Severity != tt.want.DefaultSeverity() || ev.Before != 1000 || ev.After != 1000 || ev.Dt != 27_000 {
				t.Errorf("событие %s", mxDescribe(ev))
			}
			if tt.want == CodePRPDupLeak {
				want := "дубль smpCnt 1000 после LRE (вторая копия не отброшена), dt 27 мкс"
				if msg := ev.Message(); msg != want {
					t.Errorf("текст %q, ожидается %q", msg, want)
				}
			}
			if m := res.Streams[0].Counter; m.Duplicates != 1 {
				t.Errorf("дублей в метриках %d", m.Duplicates)
			}
		})
	}
}

// TestPRPWrongLAN: LanId не A/B — всегда; «чужая» LAN — только в файле одной
// сети по имени интерфейса [PLAN, уточнения п. 19].
func TestPRPWrongLAN(t *testing.T) {
	both := svtest.Generate(svtest.StreamLE("AMU1", 200))
	other := svtest.StreamLE("AMU2", 100)
	other.PRP = &svtest.PRPConfig{Lans: []uint8{0xC}}
	bad := svtest.Generate(other)
	type want struct {
		lan           LAN
		before, after int64
		count         uint32
	}
	tests := []struct {
		name string
		file string
		pkts []svtest.Packet
		want []want
	}{
		{"обе LAN в файле без роли", "file0.pcap", both, nil},
		{"обе LAN в выходе LRE", "prp0.pcap", both, nil},
		{"обе LAN в eth0", "eth0_dump.pcap", both, []want{{LANB, 0xB, 0xA, 200}}},
		{"обе LAN в eth1", "eth1_dump.pcap", both, []want{{LANA, 0xA, 0xB, 200}}},
		{"только LAN A в eth0", "eth0.pcap", svtest.FilterLan(both, svtest.LanA), nil},
		{"LanId 0xC без роли", "file0.pcap", bad, []want{{LANOther, 0xC, 0, 100}}},
		{"LanId 0xC в eth0", "eth0.pcap", bad, []want{{LANOther, 0xC, 0xA, 100}}},
		{"LanId 0xC в prp0", "prp0.pcap", bad, []want{{LANOther, 0xC, 0, 100}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runNamed(t, DefaultConfig(), []string{tt.file}, tt.pkts)
			if tt.want == nil {
				wantCodes(t, res)
				return
			}
			wantCodes(t, res, CodePRPWrongLAN)
			evs := eventsByCode(res)[CodePRPWrongLAN]
			if len(evs) != len(tt.want) {
				t.Fatalf("PRP_WRONG_LAN: %d событий, ожидается %d", len(evs), len(tt.want))
			}
			for i, w := range tt.want {
				ev := &evs[i]
				if ev.Source != (Source{0, w.lan}) || ev.Before != w.before || ev.After != w.after ||
					ev.Count != w.count || ev.Severity != Warning || ev.StartFrame >= ev.EndFrame {
					t.Errorf("событие %s, ожидается %+v", mxDescribe(ev), w)
				}
			}
		})
	}

	msg := func(before, after int64) string {
		ev := Event{Code: CodePRPWrongLAN, Before: before, After: after, Count: 1}
		return ev.Message()
	}
	for _, tt := range []struct {
		before, after int64
		want          string
	}{
		{0xB, 0xA, "кадр LAN B в файле LAN A"},
		{0xA, 0xB, "кадр LAN A в файле LAN B"},
		{0xC, 0, "кадр PRP с LanId 0xC — не A и не B"},
		{0x0, 0xA, "кадр PRP с LanId 0x0 — не A и не B"},
	} {
		if got := msg(tt.before, tt.after); got != tt.want {
			t.Errorf("текст %q, ожидается %q", got, tt.want)
		}
	}
}

// TestPRPLSDUBad: неверный LSDUsize — PRP_LSDU_BAD (W) по кадру, не ошибка
// формата [02, 3.4], [05, 6.1].
func TestPRPLSDUBad(t *testing.T) {
	eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 3000)))
	eth1 = badLSDU(eth1, 10, 11, 2000)
	res := runNamed(t, DefaultConfig(), []string{"eth0", "eth1"}, eth0, eth1)
	wantCodes(t, res, CodePRPLSDUBad)
	evs := eventsByCode(res)[CodePRPLSDUBad]
	// Подряд идущие события потока сливает приёмник: кадры 11–12 и 2001 —
	// один интервал с Count 3.
	if len(evs) != 1 {
		t.Fatalf("PRP_LSDU_BAD: %d событий: %+v", len(evs), evs)
	}
	ev := &evs[0]
	if ev.Source != (Source{1, LANB}) || ev.Count != 3 || ev.StartFrame != 11 || ev.EndFrame != 2001 ||
		ev.Severity != Warning {
		t.Errorf("событие %s", mxDescribe(ev))
	}
	if ev.Before != ev.After+1 || ev.After <= 0 {
		t.Errorf("LSDUsize %d, ожидается %d + 1", ev.Before, ev.After)
	}
	one := *ev
	one.Count = 1
	want := "неверный LSDUsize в трейлере PRP: " + itoa(ev.Before) + ", ожидается " + itoa(ev.After)
	if msg := one.Message(); msg != want {
		t.Errorf("текст %q, ожидается %q", msg, want)
	}
	if m := mustStream(t, res, "AMU1", Source{1, LANB}); m.PRP.B.LSDUBad != 3 || m.Counter.Format != (FormatCounts{}) {
		t.Errorf("метрики LAN B: %+v, формат %+v", m.PRP.B, m.Counter.Format)
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
