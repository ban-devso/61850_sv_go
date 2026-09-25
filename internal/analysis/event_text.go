package analysis

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Тексты событий на русском [02, 3.4]. Файл принадлежит группе
// «агрегация/метрики/CLI». Значения полей по кодам — комментарий к Event.

// Message возвращает описание события на русском; для интервала (Count > 1)
// добавляются число повторов и время начала и конца в UTC. Аллоцирует;
// вызывается при выводе, а не на горячем пути.
func (e *Event) Message() string { return e.MessageIn(time.UTC) }

// MessageIn — Message со временем интервала в поясе loc (nil — UTC)
// и обозначением пояса по концу интервала (ZoneLabel): «… с 2022-11-01
// 01:48:24.000363 по 01:48:25.000000 MSK».
func (e *Event) MessageIn(loc *time.Location) string {
	loc = orUTC(loc)
	var b strings.Builder
	e.describe(&b)
	if e.Count > 1 {
		b.WriteString(" — ")
		b.WriteString(strconv.FormatUint(uint64(e.Count), 10))
		b.WriteString(plural(int64(e.Count), " раз", " раза", " раз"))
		b.WriteString(" с ")
		b.WriteString(FormatTimeIn(e.StartTS, loc))
		b.WriteString(" по ")
		if sameDay(e.StartTS, e.EndTS, loc) {
			b.WriteString(time.Unix(0, e.EndTS).In(loc).Format(clockLayout))
		} else {
			b.WriteString(FormatTimeIn(e.EndTS, loc))
		}
		b.WriteByte(' ')
		b.WriteString(ZoneLabel(e.EndTS, loc))
	}
	return b.String()
}

// describe пишет описание одного события без интервала.
func (e *Event) describe(b *strings.Builder) {
	switch e.Code {
	case CodeSVLengthBad, CodeASDUFieldSize, CodeNoASDUMismatch, CodeSmpCntRange:
		e.describeFormat(b)
	case CodeSmpCntGap:
		fmt.Fprintf(b, "разрыв smpCnt %d → %d: потеряно %d %s (по времени ≈ %d), dt %s",
			e.Before, e.After, e.LostByCnt, samples(e.LostByCnt), e.LostByTime, FormatDuration(e.Dt))
	case CodeSmpCntBack:
		e.describeBack(b)
	case CodeDuplicate:
		fmt.Fprintf(b, "дубль smpCnt %d, dt %s", e.Before, FormatDuration(e.Dt))
	case CodeStreamLost, CodeWholeSecondSkip, CodePublisherPause, CodeCaptureLoss:
		e.describePause(b)
	case CodeCaptureTimeBack:
		fmt.Fprintf(b, "метка времени кадра назад на %s", FormatDuration(e.Dt))
	case CodeTimeJitter:
		// Before и After — наименьший и наибольший dt окна агрегации.
		b.WriteString("нерегулярный интервал кадров: dt ")
		if e.Before > 0 && e.After > e.Before {
			b.WriteString(formatRange(e.Before, e.After))
		} else {
			b.WriteString(FormatDuration(e.Dt))
		}
		if e.Flags.Has(FlagCommonCause) {
			b.WriteString(", общая причина: хост захвата или коммутатор")
		}
	case CodeSyncChange:
		what := "потеря"
		if e.Flags.Has(FlagSyncRestored) || !e.Flags.Has(FlagSyncLost) && e.After != 0 {
			what = "восстановление"
		}
		fmt.Fprintf(b, "%s синхронизации %d → %d", what, e.Before, e.After)
	case CodeSmpCnt0Phase:
		e.describePhase(b)
	case CodePRPLanMissing:
		if e.Before == e.After {
			fmt.Fprintf(b, "отсчёт smpCnt %d", e.Before)
		} else {
			fmt.Fprintf(b, "отсчёты smpCnt %d…%d", e.Before, e.After)
		}
		fmt.Fprintf(b, " только в LAN %s, нет в LAN %s", lanName(e.FrameLAN), lanName(otherLAN(e.FrameLAN)))
	case CodePRPSeqGap:
		fmt.Fprintf(b, "разрыв PRP SeqNr %d → %d: пропущено %d %s",
			e.Before, e.After, e.SeqGap, plural(int64(e.SeqGap), "кадр", "кадра", "кадров"))
	default:
		e.describeP1(b)
	}
}

// describeP1 выбирает текст кода P1 [02, 3.4]: у каждой группы детекторов
// свой файл event_text_*.go.
func (e *Event) describeP1(b *strings.Builder) {
	switch e.Code {
	case CodeQuality, CodeDatasetSizeChange, CodeHSRLSDUBad:
		e.describeDataset(b)
	case CodeSmpSynchReserved, CodeMUAsync, CodeConfRevChange, CodeSimulation,
		CodeVLANMissing, CodeVLANPriority, CodeAPPIDRange, CodeDstMACBad, CodeSvIDConflict:
		e.describeIdentity(b)
	case CodePRPWrongLAN, CodePRPLSDUBad, CodePRPDupLeak:
		e.describePRPP1(b)
	default:
		b.WriteString(e.Code.String())
	}
}

// describeBack — текст SMPCNT_BACK: φ до и после — атрибуты события
// [PLAN, уточнения п. 11].
func (e *Event) describeBack(b *strings.Builder) {
	if e.Flags.Has(FlagRestart) {
		fmt.Fprintf(b, "перезапуск MU: smpCnt %d → %d", e.Before, e.After)
	} else {
		fmt.Fprintf(b, "smpCnt назад %d → %d", e.Before, e.After)
	}
	if e.HasPhase {
		fmt.Fprintf(b, ", φ %s → %s", FormatPhase(e.PhaseBefore), FormatPhase(e.PhaseAfter))
	}
}

// describeFormat — тексты ошибок формата и SMPCNT_RANGE.
func (e *Event) describeFormat(b *strings.Builder) {
	switch e.Code {
	case CodeSVLengthBad:
		fmt.Fprintf(b, "неверное поле Length SV: %d", e.Before)
		if e.After > 0 {
			fmt.Fprintf(b, " при %d %s после EtherType", e.After, bytesWord(e.After))
		}
	case CodeASDUFieldSize:
		f, ok := asduFields[e.Before]
		switch {
		case e.Before == 0:
			b.WriteString("неверный размер поля ASDU")
		case ok:
			fmt.Fprintf(b, "неверный размер поля %s (0x%02X): %d %s, ожидается %d",
				f.name, e.Before, e.After, bytesWord(e.After), f.size)
		default:
			fmt.Fprintf(b, "неверный размер поля ASDU 0x%02X: %d %s", e.Before, e.After, bytesWord(e.After))
		}
	case CodeNoASDUMismatch:
		if e.Flags.Has(FlagNoASDUChange) {
			fmt.Fprintf(b, "смена noASDU в потоке %d → %d", e.Before, e.After)
		} else {
			fmt.Fprintf(b, "noASDU %d в заголовке, ASDU в кадре %d", e.Before, e.After)
		}
	default: // CodeSmpCntRange
		fmt.Fprintf(b, "smpCnt %d вне диапазона", e.After)
		if e.Before > 0 {
			fmt.Fprintf(b, " 0…%d", e.Before-1)
		}
	}
}

// describePause — тексты разрывов по времени и CAPTURE_LOSS.
func (e *Event) describePause(b *strings.Builder) {
	dt := FormatDuration(e.Dt)
	switch e.Code {
	case CodeStreamLost:
		fmt.Fprintf(b, "потеря потока на %s: smpCnt %d → %d", dt, e.Before, e.After)
	case CodeWholeSecondSkip:
		fmt.Fprintf(b, "пропуск %d с: пауза %s, smpCnt %d → %d", e.Seconds, dt, e.Before, e.After)
	case CodePublisherPause:
		fmt.Fprintf(b, "пауза публикации %s: smpCnt %d → %d", dt, e.Before, e.After)
	default: // CodeCaptureLoss
		fmt.Fprintf(b, "потеря кадров при захвате: smpCnt %d → %d, dt %s", e.Before, e.After, dt)
	}
	if e.SeqGap != 0 {
		fmt.Fprintf(b, ", разрыв PRP SeqNr %d", e.SeqGap)
	}
	// Потери — по времени (≥ 0); LostByCnt со знаком (счётчик назад через
	// паузу) в текст не выводится: переход smpCnt виден выше.
	if e.LostByTime > 0 {
		fmt.Fprintf(b, ", потеряно ≈ %d %s", e.LostByTime, samples(e.LostByTime))
	}
	if e.HasPhase {
		fmt.Fprintf(b, ", φ %s → %s", FormatPhase(e.PhaseBefore), FormatPhase(e.PhaseAfter))
	}
	if e.Flags.Has(FlagStartArtifact) {
		b.WriteString(" (артефакт старта захвата)")
	}
}

// describePhase — тексты SMPCNT0_PHASE: Before — φ потока (подгруппы или
// до скачка), After — φ группы (после скачка), Dt — расхождение (скачок).
func (e *Event) describePhase(b *strings.Builder) {
	switch {
	case e.Flags.Has(FlagPhaseJump):
		fmt.Fprintf(b, "скачок фазы smpCnt = 0: φ %s → %s, сдвиг %s",
			FormatPhase(e.Before), FormatPhase(e.After), formatSigned(e.Dt))
	case e.IsPhaseSplit():
		fmt.Fprintf(b, "две группы MU: φ %s и %s, расхождение %s",
			FormatPhase(e.Before), FormatPhase(e.After), FormatPhase(absInt64(e.Dt)))
	default:
		fmt.Fprintf(b, "фаза smpCnt = 0: φ %s, у группы %s, расхождение %s",
			FormatPhase(e.Before), FormatPhase(e.After), formatSigned(e.Dt))
	}
	if e.Flags.Has(FlagSamplePeriodMultiple) {
		b.WriteString(", кратно периоду отсчёта (вероятен сдвиг smpCnt)")
	}
}

// asduField — поле ASDU фиксированного размера.
type asduField struct {
	name string
	size int
}

// asduFields — поля ASDU фиксированного размера по тегу [05, 12.1].
var asduFields = map[int64]asduField{
	0x82: {"smpCnt", 2},
	0x83: {"confRev", 4},
	0x84: {"refrTm", 8},
	0x85: {"smpSynch", 1},
	0x86: {"smpRate", 2},
	0x89: {"gmIdentity", 8},
}

// otherLAN — вторая сеть пары A/B.
func otherLAN(l LAN) LAN {
	if l == LANA {
		return LANB
	}
	return LANA
}

// lanName — имя LAN для текстов: A, B, A+B.
func lanName(l LAN) string {
	switch l {
	case LANA:
		return "A"
	case LANB:
		return "B"
	case LANAB:
		return "A+B"
	default:
		return "?"
	}
}

func samples(n int64) string   { return plural(n, "отсчёт", "отсчёта", "отсчётов") }
func bytesWord(n int64) string { return plural(n, "байт", "байта", "байт") }

// plural выбирает форму слова для числа n: one (1, 21…), few (2–4, 22–24…),
// many (0, 5–20, 25…).
func plural(n int64, one, few, many string) string {
	n = absInt64(n)
	if n%100 >= 11 && n%100 <= 14 {
		return many
	}
	switch n % 10 {
	case 1:
		return one
	case 2, 3, 4:
		return few
	default:
		return many
	}
}

// Форматы времени событий: дата и микросекунды (точность pcap); пояс
// задаёт вызывающий [PLAN, открытые решения: часовой пояс].
const (
	timeLayout  = "2006-01-02 15:04:05.000000"
	clockLayout = "15:04:05.000000"
)

// FormatTime форматирует метку (нс Unix) как «2006-01-02 15:04:05.000000»
// в UTC.
func FormatTime(ts int64) string { return FormatTimeIn(ts, time.UTC) }

// FormatTimeIn — FormatTime в поясе loc (nil — UTC), без обозначения пояса.
func FormatTimeIn(ts int64, loc *time.Location) string {
	return time.Unix(0, ts).In(orUTC(loc)).Format(timeLayout)
}

// ZoneLabel — обозначение пояса loc (nil — UTC) в момент ts: сокращение
// («MSK», «UTC»), а если его нет (пояс задан смещением или база даёт
// только «+03») — смещение «+03:00».
func ZoneLabel(ts int64, loc *time.Location) string {
	t := time.Unix(0, ts).In(orUTC(loc))
	if name, _ := t.Zone(); name != "" && name[0] != '+' && name[0] != '-' {
		return name
	}
	return t.Format("-07:00")
}

func orUTC(loc *time.Location) *time.Location {
	if loc == nil {
		return time.UTC
	}
	return loc
}

func sameDay(a, b int64, loc *time.Location) bool {
	ya, ma, da := time.Unix(0, a).In(loc).Date()
	yb, mb, db := time.Unix(0, b).In(loc).Date()
	return ya == yb && ma == mb && da == db
}

// FormatDuration форматирует длительность (нс, знак отбрасывается)
// по-русски с десятичной запятой: «400 нс», «27 мкс», «2,5 мс»,
// «1000,4 мс» (до 10 с), «12,346 с».
func FormatDuration(ns int64) string {
	ns = absInt64(ns)
	switch {
	case ns == 0:
		return "0 мкс"
	case ns < int64(time.Microsecond):
		return strconv.FormatInt(ns, 10) + " нс"
	case ns < int64(time.Millisecond):
		return strconv.FormatInt(roundDiv(ns, int64(time.Microsecond)), 10) + " мкс"
	case ns < 10*int64(time.Second):
		return decimal(roundDiv(ns, 100*int64(time.Microsecond)), 1) + " мс"
	default:
		return decimal(roundDiv(ns, int64(time.Millisecond)), 3) + " с"
	}
}

// FormatPhase форматирует φ или разность фаз (нс, со знаком «−» у
// отрицательных): до 1 мс — мкс с одним знаком после запятой без «,0»
// («376,5 мкс», «−505 мкс»), дальше — как FormatDuration («35,1 мс»).
func FormatPhase(ns int64) string {
	sign := ""
	if ns < 0 {
		sign = "−"
	}
	a := absInt64(ns)
	if a >= int64(time.Millisecond) {
		return sign + FormatDuration(a)
	}
	v := roundDiv(a, 100)
	s := decimal(v, 1)
	if v%10 == 0 {
		s = strconv.FormatInt(v/10, 10)
	}
	return sign + s + " мкс"
}

// formatSigned — FormatPhase с явным «+» у положительных (сдвиг,
// расхождение).
func formatSigned(ns int64) string {
	if ns > 0 {
		return "+" + FormatPhase(ns)
	}
	return FormatPhase(ns)
}

// formatRange форматирует диапазон длительностей lo…hi в единицах hi:
// «0,9…1,4 мс», «600…900 мкс».
func formatRange(lo, hi int64) string {
	h := FormatDuration(hi)
	unit := h[strings.LastIndexByte(h, ' '):]
	l := FormatDuration(lo)
	switch {
	case strings.HasSuffix(l, unit):
		l = strings.TrimSuffix(l, unit)
	case unit == " мс" && lo < int64(time.Millisecond):
		l = decimal(roundDiv(lo, 100*int64(time.Microsecond)), 1)
	default:
	}
	return l + "…" + h
}

// roundDiv — n / d с округлением половины вверх (n ≥ 0, d > 0).
func roundDiv(n, d int64) int64 { return (n + d/2) / d }

// decimal форматирует v / 10^digits с десятичной запятой (v ≥ 0).
func decimal(v int64, digits int) string {
	p := int64(1)
	for range digits {
		p *= 10
	}
	frac := strconv.FormatInt(v%p, 10)
	if pad := digits - len(frac); pad > 0 {
		frac = strings.Repeat("0", pad) + frac
	}
	return strconv.FormatInt(v/p, 10) + "," + frac
}
