package decode

import (
	"encoding/binary"
	"strings"
)

// ChannelSize — размер канала seqData: INT32 значение и quality, по 4 байта
// big-endian [05, 2].
const ChannelSize = 8

// Channels возвращает число каналов seqData (целых блоков по 8 байт).
func (a *ASDU) Channels() int { return len(a.SeqData) / ChannelSize }

// Value возвращает INT32 значение канала i (0 ≤ i < Channels()) [02, 3.1 п. 8].
// Читает seqData без копирования.
func (a *ASDU) Value(i int) int32 {
	return int32(binary.BigEndian.Uint32(a.SeqData[i*ChannelSize:])) //nolint:gosec // дополнительный код INT32
}

// Quality возвращает quality канала i (0 ≤ i < Channels()) — все 32 бита
// [02, 3.1 п. 9], [05, 2.1].
func (a *ASDU) Quality(i int) Quality {
	return Quality(binary.BigEndian.Uint32(a.SeqData[i*ChannelSize+4:]))
}

// Масштаб 9-2LE [05, 2]: ток — 1 мА на единицу, напряжение — 10 мВ.
const (
	scaleCurrent92LE = 0.001
	scaleVoltage92LE = 0.01
	channels92LE     = 8
)

// Scaled92LE возвращает значение канала i в амперах (каналы 0–3: IA, IB,
// IC, IN) или вольтах (4–7: UA, UB, UC, UN) по масштабу 9-2LE [05, 2]
// и true. Только для датасета из 8 каналов: без SCL тип каналов неизвестен,
// а на реальных дампах встречается 2, 3, 4 и 8 каналов [02, 3.1 п. 8],
// [05, 11.1], поэтому и для 8 каналов масштаб — допущение, а не факт.
// Для другого числа каналов или i вне 0…7 — false.
func (a *ASDU) Scaled92LE(i int) (float64, bool) {
	if a.Channels() != channels92LE || i < 0 || i >= channels92LE {
		return 0, false
	}
	scale := scaleCurrent92LE
	if i >= channels92LE/2 {
		scale = scaleVoltage92LE
	}
	return float64(a.Value(i)) * scale, true
}

// Quality — quality канала: 32 бита, значимы младшие 14 (байты 2–3),
// нумерация от LSB [02, 3.1 п. 9], [05, 2.1].
type Quality uint32

// Маски битов quality [05, 2.1].
const (
	QualityValidity        Quality = 0x0003 // биты 0–1
	QualityOverflow        Quality = 0x0004
	QualityOutOfRange      Quality = 0x0008
	QualityBadReference    Quality = 0x0010
	QualityOscillatory     Quality = 0x0020
	QualityFailure         Quality = 0x0040
	QualityOldData         Quality = 0x0080
	QualityInconsistent    Quality = 0x0100
	QualityInaccurate      Quality = 0x0200
	QualitySource          Quality = 0x0400 // 1 — substituted
	QualityTest            Quality = 0x0800
	QualityOperatorBlocked Quality = 0x1000
	QualityDerived         Quality = 0x2000 // расширение 9-2LE
	// QualityMask — значимые биты 0–13; биты 14–31 не используются.
	QualityMask Quality = 0x3FFF
)

// Validity — поле validity quality [05, 2.1].
type Validity uint8

// Значения validity.
const (
	ValidityGood Validity = iota
	// ValidityReserved трактуется как invalid [02, 3.1 п. 9] (Wireshark:
	// «invalid (backwards compatible)»).
	ValidityReserved
	ValidityInvalid
	ValidityQuestionable
)

// String — "good", "reserved", "invalid", "questionable".
func (v Validity) String() string {
	switch v {
	case ValidityGood:
		return "good"
	case ValidityReserved:
		return "reserved"
	case ValidityInvalid:
		return "invalid"
	default:
		return "questionable"
	}
}

// Bits возвращает значимые биты 0–13.
func (q Quality) Bits() Quality { return q & QualityMask }

// Validity возвращает validity (биты 0–1).
func (q Quality) Validity() Validity { return Validity(q & QualityValidity) }

// Good сообщает, что validity = good.
func (q Quality) Good() bool { return q.Validity() == ValidityGood }

// Invalid сообщает, что validity = invalid или reserved (трактуется как
// invalid [02, 3.1 п. 9]).
func (q Quality) Invalid() bool {
	v := q.Validity()
	return v == ValidityInvalid || v == ValidityReserved
}

// Questionable сообщает, что validity = questionable.
func (q Quality) Questionable() bool { return q.Validity() == ValidityQuestionable }

// Overflow — бит 2.
func (q Quality) Overflow() bool { return q&QualityOverflow != 0 }

// OutOfRange — бит 3.
func (q Quality) OutOfRange() bool { return q&QualityOutOfRange != 0 }

// BadReference — бит 4.
func (q Quality) BadReference() bool { return q&QualityBadReference != 0 }

// Oscillatory — бит 5.
func (q Quality) Oscillatory() bool { return q&QualityOscillatory != 0 }

// Failure — бит 6.
func (q Quality) Failure() bool { return q&QualityFailure != 0 }

// OldData — бит 7.
func (q Quality) OldData() bool { return q&QualityOldData != 0 }

// Inconsistent — бит 8.
func (q Quality) Inconsistent() bool { return q&QualityInconsistent != 0 }

// Inaccurate — бит 9.
func (q Quality) Inaccurate() bool { return q&QualityInaccurate != 0 }

// Substituted — бит 10 source: 1 — substituted, 0 — process.
func (q Quality) Substituted() bool { return q&QualitySource != 0 }

// Test — бит 11.
func (q Quality) Test() bool { return q&QualityTest != 0 }

// OperatorBlocked — бит 12.
func (q Quality) OperatorBlocked() bool { return q&QualityOperatorBlocked != 0 }

// Derived — бит 13, расширение 9-2LE: значение вычислено MU (например,
// нейтраль суммой фаз) [05, 2].
func (q Quality) Derived() bool { return q&QualityDerived != 0 }

// qualityFlagNames — имена флагов (биты 2–13) по порядку битов.
var qualityFlagNames = [...]string{
	"overflow", "outOfRange", "badReference", "oscillatory", "failure",
	"oldData", "inconsistent", "inaccurate", "substituted", "test",
	"operatorBlocked", "derived",
}

// String возвращает validity и выставленные флаги через пробел, например
// "invalid test". Аллоцирует; не для горячего пути.
func (q Quality) String() string {
	var b strings.Builder
	b.WriteString(q.Validity().String())
	for i, n := range qualityFlagNames {
		if q&(QualityOverflow<<i) != 0 {
			b.WriteByte(' ')
			b.WriteString(n)
		}
	}
	return b.String()
}
