package analysis

import "strings"

// describeDataset — тексты кодов P1 [02, 3.4]; файл принадлежит группа «датасет и quality»,
// числа и подробности дописывает она.
func (e *Event) describeDataset(b *strings.Builder) {
	switch e.Code {
	case CodeQuality:
		b.WriteString("смена quality канала")
	case CodeDatasetSizeChange:
		b.WriteString("смена размера датасета seqData без смены confRev")
	case CodeHSRLSDUBad:
		b.WriteString("неверный LSDUsize в теге HSR")
	default:
		b.WriteString(e.Code.String())
	}
}
