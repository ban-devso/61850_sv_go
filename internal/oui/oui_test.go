package oui

import (
	"net"
	"strings"
	"testing"
)

// mustMAC разбирает MAC-адрес вида 9c:d3:32:00:a0:e3.
func mustMAC(tb testing.TB, s string) [6]byte {
	tb.Helper()
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		tb.Fatalf("некорректный MAC %q: %v", s, err)
	}
	return [6]byte(hw)
}

func TestLookup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mac    string
		vendor string
		ok     bool
	}{
		// Реальный OUI из дампов проекта: /24, строка с табуляциями.
		{"дамп /24", "9c:d3:32:00:a0:e3", "PLC Technology Ltd", true},
		{"дамп /24 другой MU", "9c:d3:32:01:41:3a", "PLC Technology Ltd", true},
		// Начало базы: строки без табуляции, разделитель — пробел.
		{"/24 через пробел", "00:00:0c:12:34:56", "Cisco Systems, Inc", true},
		{"/24 через пробел, имя с пробелами", "00:03:d7:00:00:01", "NextNet Wireless, Inc.", true},
		// /28: 00:55:DA:E0/28 Victorsure Limited, за ним 00:55:DA:F0 нет.
		{"/28 начало блока", "00:55:da:e0:00:00", "Victorsure Limited", true},
		{"/28 конец блока", "00:55:da:ef:ff:ff", "Victorsure Limited", true},
		{"/28 вне блока", "00:55:da:f0:00:00", "", false},
		{"/28 первый блок", "00:55:da:00:00:00", "Shinko Technos co.,ltd.", true},
		// /36: 00:1B:C5:00:40/36 Intellvisions, за ним 00:1B:C5:00:50 нет.
		{"/36 начало блока", "00:1b:c5:00:40:00", "Intellvisions Software Ltd", true},
		{"/36 конец блока", "00:1b:c5:00:4f:ff", "Intellvisions Software Ltd", true},
		{"/36 вне блока выше", "00:1b:c5:00:50:00", "", false},
		{"/36 соседний блок ниже", "00:1b:c5:00:3f:ff", "MicroSigns Technologies Inc", true},
		{"/36 первый блок", "00:1b:c5:00:00:00", "Converging Systems Inc.", true},
		// Неизвестный префикс.
		{"неизвестный", "9c:d3:31:00:00:00", "", false},
		// Групповой SV-адрес 61850: в базе производителя нет.
		{"групповой SV", "01:0c:cd:04:00:00", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			vendor, ok := Lookup(mustMAC(t, tt.mac))
			if vendor != tt.vendor || ok != tt.ok {
				t.Errorf("Lookup(%s) = (%q, %v), ожидалось (%q, %v)",
					tt.mac, vendor, ok, tt.vendor, tt.ok)
			}
		})
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		mac       string
		local     bool
		multicast bool
	}{
		{"9c:d3:32:00:a0:e3", false, false},
		{"02:00:00:00:00:01", true, false},
		{"01:0c:cd:04:00:00", false, true},
		{"03:00:00:00:00:00", true, true},
		{"ff:ff:ff:ff:ff:ff", true, true},
	}
	for _, tt := range tests {
		mac := mustMAC(t, tt.mac)
		if got := LocallyAdministered(mac); got != tt.local {
			t.Errorf("LocallyAdministered(%s) = %v, ожидалось %v", tt.mac, got, tt.local)
		}
		if got := Multicast(mac); got != tt.multicast {
			t.Errorf("Multicast(%s) = %v, ожидалось %v", tt.mac, got, tt.multicast)
		}
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()

	tests := []struct {
		mac  string
		want string
	}{
		{"9c:d3:32:00:a0:e3", "PLC Technology Ltd"},
		{"00:1b:c5:00:40:01", "Intellvisions Software Ltd"},
		{"02:00:00:00:00:01", "локально администрируемый"},
		// 02:07:01 есть в базе (Racal-Datacom), но бит U/L важнее.
		{"02:07:01:00:00:00", "локально администрируемый"},
		{"01:0c:cd:04:00:00", "групповой"},
		{"ff:ff:ff:ff:ff:ff", "групповой"},
		{"9c:d3:31:00:00:00", ""},
	}
	for _, tt := range tests {
		if got := Describe(mustMAC(t, tt.mac)); got != tt.want {
			t.Errorf("Describe(%s) = %q, ожидалось %q", tt.mac, got, tt.want)
		}
	}
}

func TestParseSynthetic(t *testing.T) {
	t.Parallel()

	src := strings.Join([]string{
		"# комментарий",
		"",
		"AA:BB:CC\tShort\tFull Name Inc.",
		"AA:BB:CC:10/28\tMid         \tMid Vendor   ",
		"AA:BB:CC:10:20/36\tDeep\tDeep Vendor\r",
		"AA:BB:CD\tOnlyShort",
		"AA:BB:CE Space Vendor With Spaces ",
	}, "\n")
	d, err := parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := len(d.entries); got != 5 {
		t.Fatalf("записей %d, ожидалось 5", got)
	}

	tests := []struct {
		mac    string
		vendor string
		ok     bool
	}{
		{"aa:bb:cc:00:00:00", "Full Name Inc.", true},
		{"aa:bb:cc:0f:ff:ff", "Full Name Inc.", true},
		{"aa:bb:cc:10:00:00", "Mid Vendor", true},
		{"aa:bb:cc:10:1f:ff", "Mid Vendor", true},
		{"aa:bb:cc:10:20:00", "Deep Vendor", true},
		{"aa:bb:cc:10:2f:ff", "Deep Vendor", true},
		{"aa:bb:cc:10:30:00", "Mid Vendor", true},
		{"aa:bb:cc:1f:ff:ff", "Mid Vendor", true},
		{"aa:bb:cc:20:00:00", "Full Name Inc.", true},
		{"aa:bb:cd:00:00:00", "OnlyShort", true},
		{"aa:bb:ce:00:00:00", "Vendor With Spaces", true},
		{"aa:bb:cf:00:00:00", "", false},
	}
	for _, tt := range tests {
		vendor, ok := d.lookup(mustMAC(t, tt.mac))
		if vendor != tt.vendor || ok != tt.ok {
			t.Errorf("lookup(%s) = (%q, %v), ожидалось (%q, %v)",
				tt.mac, vendor, ok, tt.vendor, tt.ok)
		}
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		line string
	}{
		{"нет имени", "AA:BB:CC"},
		{"пустое имя", "AA:BB:CC\t  \t "},
		{"не hex", "AA:BG:CC\tX\tX"},
		{"короткий октет", "AA:B:CC\tX\tX"},
		{"мало октетов", "AA:BB\tX\tX"},
		{"много октетов", "AA:BB:CC:DD:EE:FF:00\tX\tX"},
		{"4 октета без маски", "AA:BB:CC:DD\tX\tX"},
		{"неподдерживаемая маска", "AA:BB:CC:DD/32\tX\tX"},
		{"маска не число", "AA:BB:CC:DD/2x\tX\tX"},
		{"мало октетов для маски", "AA:BB:CC/36\tX\tX"},
		{"биты за маской", "AA:BB:CC:1F/28\tX\tX"},
		{"дубликат", "AA:BB:CC\tX\tX\nAA:BB:CC\tY\tY"},
	}
	for _, tt := range tests {
		if _, err := parse(tt.line); err == nil {
			t.Errorf("%s: parse(%q) без ошибки", tt.name, tt.line)
		}
	}
}

// TestEmbedded проверяет, что встроенная база разобрана целиком. Числа
// пересчитать при обновлении data/oui.txt.
func TestEmbedded(t *testing.T) {
	t.Parallel()

	d, err := parse(raw)
	if err != nil {
		t.Fatalf("parse встроенной базы: %v", err)
	}
	counts := map[uint8]int{}
	for _, e := range d.entries {
		counts[uint8(e.key>>levelShift)]++
	}
	want := map[uint8]int{24: 34829, 28: 5110, 36: 10373}
	for bits, n := range want {
		if counts[bits] != n {
			t.Errorf("префиксов /%d: %d, ожидалось %d", bits, counts[bits], n)
		}
	}
}

func TestLookupNoAllocs(t *testing.T) {
	mac := mustMAC(t, "00:1b:c5:00:40:01")
	Lookup(mac)
	if n := testing.AllocsPerRun(100, func() {
		Lookup(mac)
		Describe(mac)
	}); n != 0 {
		t.Errorf("аллокаций на вызов: %v, ожидалось 0", n)
	}
}
