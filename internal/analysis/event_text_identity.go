package analysis

import (
	"fmt"
	"strings"
)

// describeIdentity — тексты кодов P1 [02, 3.4] группы «конфигурация
// и идентификация»; файл принадлежит группе. Значения — комментарий
// к Event.
func (e *Event) describeIdentity(b *strings.Builder) {
	switch e.Code {
	case CodeSmpSynchReserved:
		fmt.Fprintf(b, "зарезервированное значение smpSynch %d", e.After)
		if e.Before >= 0 {
			fmt.Fprintf(b, " (было %d)", e.Before)
		}
	case CodeMUAsync:
		fmt.Fprintf(b, "MU синхронизирован от grandmaster %s, большинство потоков — от %s",
			GmIdentity(e.Before), GmIdentity(e.After)) //nolint:gosec // EUI-64 битами
	case CodeConfRevChange:
		fmt.Fprintf(b, "смена confRev %d → %d", e.Before, e.After)
	case CodeSimulation:
		b.WriteString("выставлен бит Simulate (бит 15 Reserved1)")
	case CodeVLANMissing:
		b.WriteString("кадры SV без тега 802.1Q")
	case CodeVLANPriority:
		e.describePriority(b)
	case CodeAPPIDRange:
		fmt.Fprintf(b, "APPID 0x%04X вне диапазона 0x%04X–0x%04X", e.Before, appidMin, appidMax)
	case CodeDstMACBad:
		m := MACValue(e.Before)
		if e.Severity == Error {
			fmt.Fprintf(b, "MAC назначения %s не групповой (бит I/G = 0)", hexColon(m[:]))
		} else {
			fmt.Fprintf(b, "MAC назначения %s вне диапазона 01:0c:cd:04:xx:xx", hexColon(m[:]))
		}
	case CodeSvIDConflict:
		e.describeConflict(b)
	default:
		b.WriteString(e.Code.String())
	}
}

// describePriority — «priority 6 у 11 потоков, 7 у 1 потока, ожидается 4».
func (e *Event) describePriority(b *strings.Builder) {
	b.WriteString("priority")
	sep := " "
	for p, n := range e.PriorityCounts() {
		if n == 0 {
			continue
		}
		fmt.Fprintf(b, "%s%d у %d %s", sep, p, n, plural(int64(n), "потока", "потоков", "потоков"))
		sep = ", "
	}
	fmt.Fprintf(b, ", ожидается %d", e.After)
}

// describeConflict — SVID_CONFLICT: разные src MAC или APPID/VLAN.
func (e *Event) describeConflict(b *strings.Builder) {
	if e.Flags.Has(FlagAPPIDVLANConflict) {
		fmt.Fprintf(b, "svID %q от src MAC %s с разными APPID/VLAN: %s и %s",
			e.Stream.SvID, hexColon(e.Stream.Src[:]), appidVLANText(e.Before), appidVLANText(e.After))
		return
	}
	first, cur := MACValue(e.Before), MACValue(e.After)
	fmt.Fprintf(b, "svID %q от разных src MAC: %s и %s", e.Stream.SvID, hexColon(first[:]), hexColon(cur[:]))
}

// appidVLANText — «APPID 0x4000 VLAN 2» или «APPID 0x4000 без VLAN».
func appidVLANText(v int64) string {
	appid, vid := ConflictAPPIDVLAN(v)
	if vid == NoVLAN {
		return fmt.Sprintf("APPID 0x%04X без VLAN", appid)
	}
	return fmt.Sprintf("APPID 0x%04X VLAN %d", appid, vid)
}
