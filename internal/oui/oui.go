package oui

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

//go:embed data/oui.txt
var raw string

// Длины префиксов базы manuf, от наиболее специфичной: MA-S (/36), MA-M
// (/28) и MA-L (/24).
var levels = [...]uint8{36, 28, 24}

// levelShift — сдвиг длины префикса в ключе записи: младшие 48 бит ключа —
// адрес с обнулёнными битами за маской, старшие — длина префикса.
const levelShift = 48

// entry — префикс базы. Имя производителя — подстрока встроенного текста
// src[off:off+n], отдельной копии строк нет.
type entry struct {
	key uint64
	off uint32
	n   uint32
}

// db — разобранная база: записи всех длин префиксов, отсортированные по key.
type db struct {
	src     string
	entries []entry
}

// base разбирает встроенную базу один раз, при первом обращении.
var base = sync.OnceValue(func() *db {
	d, err := parse(raw)
	if err != nil {
		// База встроена при сборке и проверяется тестом TestEmbedded:
		// ошибка здесь — дефект сборки, а не входных данных.
		panic("oui: встроенная база повреждена: " + err.Error())
	}
	return d
})

// Lookup возвращает производителя по наиболее специфичному префиксу базы
// (/36, затем /28, затем /24): полное имя, если оно есть, иначе краткое.
// Биты I/G и U/L не учитываются. После первого вызова работает без
// аллокаций.
func Lookup(mac [6]byte) (vendor string, ok bool) {
	return base().lookup(mac)
}

// LocallyAdministered сообщает, что адрес локально администрируемый (бит
// U/L первого октета): такой адрес не назначен производителю IEEE.
func LocallyAdministered(mac [6]byte) bool {
	return mac[0]&0x02 != 0
}

// Multicast сообщает, что адрес групповой (бит I/G первого октета), в том
// числе широковещательный.
func Multicast(mac [6]byte) bool {
	return mac[0]&0x01 != 0
}

// Describe возвращает описание адреса источника для отчёта: «групповой»,
// «локально администрируемый», производителя по базе или пустую строку,
// если производитель неизвестен. Признаки адреса проверяются раньше базы:
// в ней есть исторические префиксы с установленным битом U/L.
func Describe(mac [6]byte) string {
	switch {
	case Multicast(mac):
		return "групповой"
	case LocallyAdministered(mac):
		return "локально администрируемый"
	}
	vendor, _ := Lookup(mac)
	return vendor
}

func (d *db) lookup(mac [6]byte) (string, bool) {
	v := uint64(mac[0])<<40 | uint64(mac[1])<<32 | uint64(mac[2])<<24 |
		uint64(mac[3])<<16 | uint64(mac[4])<<8 | uint64(mac[5])
	for _, bits := range levels {
		key := uint64(bits)<<levelShift | v&prefixMask(bits)
		i, found := slices.BinarySearchFunc(d.entries, key, cmpKey)
		if found {
			e := d.entries[i]
			return d.src[e.off : e.off+e.n], true
		}
	}
	return "", false
}

func cmpKey(e entry, key uint64) int {
	switch {
	case e.key < key:
		return -1
	case e.key > key:
		return 1
	}
	return 0
}

// prefixMask — маска старших bits бит 48-битного адреса.
func prefixMask(bits uint8) uint64 {
	return (1<<48 - 1) &^ (1<<(48-bits) - 1)
}

// parse разбирает базу в формате Wireshark manuf. Строка —
// «префикс<TAB>краткое имя[<TAB>полное имя]»; в начале файла поля
// разделены пробелом, и тогда полное имя — остаток строки. Поля дополнены
// пробелами. Префикс — 3 октета (/24) или октеты с маской /28 и /36:
// 00:55:DA:E0/28, 00:1B:C5:00:40/36. Пустые строки и # пропускаются.
func parse(src string) (*db, error) {
	if uint64(len(src)) > 1<<32-1 {
		return nil, errors.New("база больше 4 ГиБ")
	}
	d := &db{
		src:     src,
		entries: make([]entry, 0, strings.Count(src, "\n")+1),
	}
	for pos, lineNo := 0, 1; pos < len(src); lineNo++ {
		end := strings.IndexByte(src[pos:], '\n')
		if end < 0 {
			end = len(src)
		} else {
			end += pos
		}
		e, skip, err := parseLine(src, pos, end)
		if err != nil {
			return nil, fmt.Errorf("строка %d: %w", lineNo, err)
		}
		if !skip {
			d.entries = append(d.entries, e)
		}
		pos = end + 1
	}
	slices.SortFunc(d.entries, func(a, b entry) int { return cmpKey(a, b.key) })
	for i := 1; i < len(d.entries); i++ {
		if d.entries[i].key == d.entries[i-1].key {
			return nil, fmt.Errorf("повторный префикс у %q", d.name(d.entries[i]))
		}
	}
	return d, nil
}

func (d *db) name(e entry) string {
	return d.src[e.off : e.off+e.n]
}

// parseLine разбирает строку src[lo:hi]. Имя записи задаётся смещением в
// src, поэтому работа идёт с индексами, а не с подстроками.
func parseLine(src string, lo, hi int) (e entry, skip bool, err error) {
	lo, hi = trim(src, lo, hi)
	if lo == hi || src[lo] == '#' {
		return entry{}, true, nil
	}
	line := src[lo:hi]
	sep := byte(' ')
	if strings.IndexByte(line, '\t') >= 0 {
		sep = '\t'
	}
	prefixEnd := strings.IndexByte(line, sep)
	if prefixEnd < 0 {
		return entry{}, false, errors.New("нет имени производителя")
	}
	key, err := parsePrefix(strings.TrimRight(line[:prefixEnd], " "))
	if err != nil {
		return entry{}, false, err
	}

	// Краткое имя до следующего разделителя, полное — остаток строки.
	shortLo, fullHi := lo+prefixEnd+1, hi
	shortHi, fullLo := fullHi, fullHi
	if i := strings.IndexByte(src[shortLo:hi], sep); i >= 0 {
		shortHi, fullLo = shortLo+i, shortLo+i+1
	}
	nameLo, nameHi := trim(src, fullLo, fullHi)
	if nameLo == nameHi {
		nameLo, nameHi = trim(src, shortLo, shortHi)
	}
	if nameLo == nameHi {
		return entry{}, false, errors.New("пустое имя производителя")
	}
	// Длина src проверена в parse: смещения укладываются в uint32.
	e = entry{
		key: key,
		off: uint32(nameLo),          //nolint:gosec // len(src) < 2^32
		n:   uint32(nameHi - nameLo), //nolint:gosec // len(src) < 2^32
	}
	return e, false, nil
}

// trim сужает диапазон src[lo:hi], отбрасывая пробельные символы по краям.
func trim(src string, lo, hi int) (newLo, newHi int) {
	for lo < hi && isSpace(src[lo]) {
		lo++
	}
	for hi > lo && isSpace(src[hi-1]) {
		hi--
	}
	return lo, hi
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r'
}

// parsePrefix разбирает префикс вида 00:1B:C5:00:40/36 в ключ записи.
func parsePrefix(s string) (uint64, error) {
	hexPart, maskPart, hasMask := strings.Cut(s, "/")
	var v uint64
	octets := 0
	for part := range strings.SplitSeq(hexPart, ":") {
		if len(part) != 2 || octets == 6 {
			return 0, fmt.Errorf("некорректный префикс %q", s)
		}
		b, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return 0, fmt.Errorf("некорректный префикс %q", s)
		}
		v |= b << (40 - 8*octets)
		octets++
	}

	bits := 24
	switch {
	case hasMask:
		n, err := strconv.Atoi(maskPart)
		if err != nil || (n != 28 && n != 36) {
			return 0, fmt.Errorf("неподдерживаемая маска в префиксе %q", s)
		}
		bits = n
		if octets*8 < bits {
			return 0, fmt.Errorf("октетов меньше маски в префиксе %q", s)
		}
	case octets != 3:
		return 0, fmt.Errorf("префикс без маски не из 3 октетов %q", s)
	}
	if v&^prefixMask(uint8(bits)) != 0 {
		return 0, fmt.Errorf("биты за маской в префиксе %q", s)
	}
	return uint64(bits)<<levelShift | v, nil
}
