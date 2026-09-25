package report

import (
	"strconv"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// identityAttrs — атрибуты событий группы «конфигурация и идентификация»;
// значения — как в комментарии к analysis.Event.
func identityAttrs(ev *analysis.Event) []Attr {
	switch ev.Code {
	case analysis.CodeConfRevChange:
		return []Attr{num("confRev до", ev.Before), num("confRev после", ev.After)}
	case analysis.CodeSmpSynchReserved:
		if ev.Before < 0 {
			return []Attr{num("smpSynch", ev.After)}
		}
		return []Attr{num("smpSynch до", ev.Before), num("smpSynch", ev.After)}
	case analysis.CodeVLANPriority:
		var a []Attr
		for p, n := range ev.PriorityCounts() {
			if n > 0 {
				a = append(a, Attr{"priority " + strconv.Itoa(p) + ", потоков", strconv.Itoa(n)})
			}
		}
		return append(a, num("ожидается", ev.After))
	case analysis.CodeAPPIDRange:
		return []Attr{{"APPID", APPID(ev.Before).String()}} //nolint:gosec // APPID 16 бит
	case analysis.CodeDstMACBad:
		return []Attr{{"dst MAC", MAC(analysis.MACValue(ev.Before)).String()}}
	case analysis.CodeSvIDConflict:
		if ev.Flags.Has(analysis.FlagAPPIDVLANConflict) {
			return []Attr{{"APPID/VLAN первого", appidVLAN(ev.Before)}, {"APPID/VLAN", appidVLAN(ev.After)}}
		}
		return []Attr{
			{"src MAC первого", MAC(analysis.MACValue(ev.Before)).String()},
			{"src MAC", MAC(analysis.MACValue(ev.After)).String()},
		}
	case analysis.CodeMUAsync:
		return []Attr{
			{"gmIdentity", analysis.GmIdentity(ev.Before).String()},            //nolint:gosec // EUI-64 битами
			{"gmIdentity большинства", analysis.GmIdentity(ev.After).String()}, //nolint:gosec // EUI-64 битами
		}
	case analysis.CodeSimulation:
		return []Attr{{"Simulate", "1"}}
	default: // VLAN_MISSING
		return []Attr{{"тег 802.1Q", "нет"}}
	}
}

// appidVLAN — «0x4000/2» или «0x4000/без VLAN».
func appidVLAN(v int64) string {
	appid, vid := analysis.ConflictAPPIDVLAN(v)
	if vid == analysis.NoVLAN {
		return APPID(appid).String() + "/без VLAN"
	}
	return APPID(appid).String() + "/" + strconv.Itoa(int(vid))
}
