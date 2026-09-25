package analysis

import "strings"

// describePRPP1 — тексты кодов P1 [02, 3.4]; файл принадлежит группа «PRP P1»,
// числа и подробности дописывает она.
func (e *Event) describePRPP1(b *strings.Builder) {
	switch e.Code {
	case CodePRPWrongLAN:
		b.WriteString("кадр PRP с чужим или неверным LanId")
	case CodePRPLSDUBad:
		b.WriteString("неверный LSDUsize в трейлере PRP")
	case CodePRPDupLeak:
		b.WriteString("дубль после LRE")
	default:
		b.WriteString(e.Code.String())
	}
}
