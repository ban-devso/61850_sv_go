package analysis

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Группа «PRP P1»: роль файла захвата по имени интерфейса [PLAN, уточнения
// п. 17, 19], [02, 3.2]. На объектах сети каждый интерфейс пишется в свой
// файл: eth0 — LAN A, eth1 — LAN B, prp0 — выход LRE без RCT [05, 11.1].
// Файл принадлежит группе.
//
// Роль ищется по имени файла без каталога, без учёта регистра. Шаблон —
// слово: он совпадает, только если до и после него в имени стоит не
// буква и не цифра (или край имени). Так «eth0_dump_01_48_22_….pcap»,
// «capture-eth1.pcapng» и «prp0.pcap» получают роль, а «veth0.pcap» и
// «eth10.pcap» — нет. Если в имени есть шаблоны разных ролей, выигрывает
// самое левое совпадение (интерфейс обычно стоит в начале имени); при
// совпадении в одной позиции — порядок LAN A, LAN B, выход LRE.

// IfaceRole — роль файла захвата по имени интерфейса.
type IfaceRole uint8

// Роли файла.
const (
	RoleNone IfaceRole = iota // имя не указывает интерфейс
	RoleLANA                  // одна сеть: LAN A (по умолчанию eth0)
	RoleLANB                  // одна сеть: LAN B (по умолчанию eth1)
	RoleLRE                   // выход LRE без RCT (по умолчанию prp0)
)

// String — имя роли для JSON: "none", "lan_a", "lan_b", "lre".
func (r IfaceRole) String() string {
	switch r {
	case RoleLANA:
		return "lan_a"
	case RoleLANB:
		return "lan_b"
	case RoleLRE:
		return "lre"
	default:
		return "none"
	}
}

// Text — роль по-русски для отчётов: «LAN A», «LAN B», «выход LRE», «—».
func (r IfaceRole) Text() string {
	switch r {
	case RoleLANA:
		return "LAN A"
	case RoleLANB:
		return "LAN B"
	case RoleLRE:
		return "выход LRE"
	default:
		return "—"
	}
}

// MarshalText — роль строкой, как String (JSON).
func (r IfaceRole) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// LAN — сеть файла с ролью LAN A или LAN B; иначе LANNone.
func (r IfaceRole) LAN() LAN {
	switch r {
	case RoleLANA:
		return LANA
	case RoleLANB:
		return LANB
	default:
		return LANNone
	}
}

// IfaceRoleOf возвращает роль файла с именем name по шаблонам Config
// (IfaceLANA, IfaceLANB, IfaceLRE).
func (c *Config) IfaceRoleOf(name string) IfaceRole {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.ToLower(name)
	best, pos := RoleNone, len(name)+1
	for _, r := range [...]struct {
		role IfaceRole
		list string
	}{{RoleLANA, c.IfaceLANA}, {RoleLANB, c.IfaceLANB}, {RoleLRE, c.IfaceLRE}} {
		for p := range ifacePatterns(r.list) {
			if at := wordIndex(name, strings.ToLower(p)); at >= 0 && at < pos {
				best, pos = r.role, at
			}
		}
	}
	return best
}

// ifacePatterns перечисляет непустые шаблоны списка «a, b, c».
func ifacePatterns(list string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for p := range strings.SplitSeq(list, ",") {
			if p = strings.TrimSpace(p); p != "" && !yield(p) {
				return
			}
		}
	}
}

// wordIndex возвращает позицию первого вхождения w в s, отделённого от
// соседних символов не буквами и не цифрами, или −1.
func wordIndex(s, w string) int {
	for off := 0; off+len(w) <= len(s); {
		i := strings.Index(s[off:], w)
		if i < 0 {
			return -1
		}
		i += off
		end := i + len(w)
		if (i == 0 || !isWordByte(s[i-1])) && (end == len(s) || !isWordByte(s[end])) {
			return i
		}
		off = i + 1
	}
	return -1
}

// isWordByte — буква или цифра ASCII (байты UTF-8 не ASCII тоже считаются
// частью слова: кириллица в имени не рвёт шаблон).
func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b >= 0x80
}

// isSeparator — символ ASCII не буква и не цифра (разделитель в имени файла).
func isSeparator(ch rune) bool {
	return ch < 0x80 && !isWordByte(byte(unicode.ToLower(ch))) //nolint:gosec // ch < 0x80
}

// validateIface проверяет шаблоны ролей: шаблон — непустое слово без
// разделителей, один шаблон — у одной роли.
func (c *Config) validateIface() error {
	var errs []error
	seen := map[string]string{}
	for _, r := range [...]struct{ key, list string }{
		{"iface_lan_a", c.IfaceLANA}, {"iface_lan_b", c.IfaceLANB}, {"iface_lre", c.IfaceLRE},
	} {
		for p := range ifacePatterns(r.list) {
			lp := strings.ToLower(p)
			if strings.IndexFunc(lp, isSeparator) >= 0 {
				errs = append(errs, fmt.Errorf("%s: шаблон %q — не слово из букв и цифр", r.key, p))
				continue
			}
			if k, ok := seen[lp]; ok {
				errs = append(errs, fmt.Errorf("%s: шаблон %q уже задан в %s", r.key, p, k))
				continue
			}
			seen[lp] = r.key
		}
	}
	return errors.Join(errs...)
}
