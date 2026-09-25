package analysis

import (
	"fmt"
	"strings"

	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// describeDataset — тексты кодов группы «датасет, quality и HSR» [02, 3.4]
// (dataset.go); значения полей — комментарий к Event.
func (e *Event) describeDataset(b *strings.Builder) {
	switch e.Code {
	case CodeQuality:
		before, after := decode.Quality(e.Before), decode.Quality(e.After) //nolint:gosec // 14 бит quality
		fmt.Fprintf(b, "quality канала %d: %s → %s (0x%04X → 0x%04X)",
			e.Channel, before, after, uint32(before), uint32(after))
		if s := qualityAppeared(before, after); s != "" {
			b.WriteString(", появилось: ")
			b.WriteString(s)
		}
	case CodeDatasetSizeChange:
		fmt.Fprintf(b, "размер seqData %d → %d байт", e.Before, e.After)
		if e.Before%decode.ChannelSize == 0 && e.After%decode.ChannelSize == 0 {
			fmt.Fprintf(b, " (%d → %d %s)", e.Before/decode.ChannelSize, e.After/decode.ChannelSize,
				plural(e.After/decode.ChannelSize, "канал", "канала", "каналов"))
		}
		b.WriteString(" без смены confRev")
	case CodeHSRLSDUBad:
		fmt.Fprintf(b, "неверный LSDUsize в теге HSR: %d, ожидается %d", e.Before, e.After)
	default:
		b.WriteString(e.Code.String())
	}
}

// qualityAppeared — признаки, давшие QUALITY при переходе p → q: новое
// значение validity и появившиеся флаги событий, через запятую.
func qualityAppeared(p, q decode.Quality) string {
	var parts []string
	if v := q.Validity(); v != decode.ValidityGood && v != p.Validity() {
		s := "validity " + v.String()
		if v == decode.ValidityReserved {
			s += " (трактуется как invalid)"
		}
		parts = append(parts, s)
	}
	flags := []struct {
		mask decode.Quality
		attr QualityAttr
	}{
		{decode.QualityFailure, QualityFailure},
		{decode.QualityOldData, QualityOldData},
		{decode.QualitySource, QualitySubstituted},
		{decode.QualityTest, QualityTest},
		{decode.QualityOperatorBlocked, QualityOperatorBlocked},
	}
	for _, f := range flags {
		if q&^p&f.mask != 0 {
			parts = append(parts, f.attr.String())
		}
	}
	return strings.Join(parts, ", ")
}
