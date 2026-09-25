package analysis

import (
	"fmt"
	"strings"
)

// describePRPP1 — тексты кодов P1 группы «PRP P1» [02, 3.4]; значения
// полей — комментарий к Event, правила — prp_p1.go.
func (e *Event) describePRPP1(b *strings.Builder) {
	switch e.Code {
	case CodePRPWrongLAN:
		if e.Before != 0xA && e.Before != 0xB {
			fmt.Fprintf(b, "кадр PRP с LanId 0x%X — не A и не B", e.Before)
			return
		}
		fmt.Fprintf(b, "кадр LAN %s в файле LAN %s", lanIDName(e.Before), lanIDName(e.After))
	case CodePRPLSDUBad:
		fmt.Fprintf(b, "неверный LSDUsize в трейлере PRP: %d, ожидается %d", e.Before, e.After)
	case CodePRPDupLeak:
		fmt.Fprintf(b, "дубль smpCnt %d после LRE (вторая копия не отброшена), dt %s",
			e.Before, FormatDuration(e.Dt))
	default:
		b.WriteString(e.Code.String())
	}
}

// lanIDName — буква сети по LanId: 0xA — «A», 0xB — «B», иначе 0x…
func lanIDName(id int64) string {
	switch id {
	case 0xA:
		return "A"
	case 0xB:
		return "B"
	default:
		return fmt.Sprintf("0x%X", id)
	}
}
