package analysis

import "strings"

// describeIdentity — тексты кодов P1 [02, 3.4]; файл принадлежит группа «конфигурация и идентификация»,
// числа и подробности дописывает она.
func (e *Event) describeIdentity(b *strings.Builder) {
	switch e.Code {
	case CodeSmpSynchReserved:
		b.WriteString("зарезервированное значение smpSynch")
	case CodeMUAsync:
		b.WriteString("MU синхронизированы от разных grandmaster")
	case CodeConfRevChange:
		b.WriteString("смена confRev")
	case CodeSimulation:
		b.WriteString("выставлен бит Simulate")
	case CodeVLANMissing:
		b.WriteString("кадр SV без тега 802.1Q")
	case CodeVLANPriority:
		b.WriteString("priority VLAN отличается от ожидаемого")
	case CodeAPPIDRange:
		b.WriteString("APPID вне диапазона 0x4000–0x7FFF")
	case CodeDstMACBad:
		b.WriteString("неверный MAC назначения")
	case CodeSvIDConflict:
		b.WriteString("конфликт svID")
	default:
		b.WriteString(e.Code.String())
	}
}
