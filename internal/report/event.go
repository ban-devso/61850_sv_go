package report

import (
	"iter"
	"strconv"
	"strings"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// Event — событие анализа в виде для отчёта. Значения по кодам —
// комментарий к analysis.Event; основные из них с подписями — Attrs.
type Event struct {
	Index    int
	Code     string // код [02, 3.4]: "PUBLISHER_PAUSE"
	Severity string // "E", "W", "I"
	// Message — текст на русском; время интервала — в поясе отчёта.
	Message string
	// Stream — индекс потока в Report.Streams; −1 — событие файла
	// (SV_LENGTH_BAD без svID, CAPTURE_TIME_BACK, раскол группы MU).
	Stream int
	// SvID, Src, SrcVendor — поток события; у событий файла SvID пуст,
	// Src задан, если известен (HasSrc).
	SvID      string
	Src       MAC
	HasSrc    bool
	SrcVendor string
	// Source — источник (у объединённого потока — LAN A+B), Frame — файл
	// и LAN кадра начала: номер StartFrame — в этом файле.
	Source, Frame Source
	// Start, End — первое и последнее событие интервала (Count > 1), кадры —
	// номера в файле Frame.
	Start, End           Time
	StartFrame, EndFrame uint64
	Count                uint32
	// Значения (единицы — нс, отсчёты, smpCnt) — как в analysis.Event.
	Before, After         int64
	Dt                    int64
	LostByCnt, LostByTime int64
	Seconds, SeqGap       int32
	// HasPhase — PhaseBefore, PhaseAfter заданы (φ участков до и после
	// разрыва, нс).
	HasPhase                bool
	PhaseBefore, PhaseAfter int64
	// Flags — имена флагов ("start_artifact"…), без флагов — [].
	Flags []string
	// Channel — канал seqData с 1 у QUALITY; 0 — событие не о канале.
	Channel int32

	ev *analysis.Event
}

// NumEvents — число сохранённых событий.
func (r *Report) NumEvents() int { return len(r.res.Events) }

// Event возвращает событие i (0 ≤ i < NumEvents). Строит текст
// и аллоцирует; вызывается при выводе.
func (r *Report) Event(i int) Event {
	ev := &r.res.Events[i]
	out := Event{
		Index: i, Code: ev.Code.String(), Severity: ev.Severity.String(),
		Message: ev.MessageIn(r.loc), Stream: -1,
		SvID: ev.Stream.SvID, Source: r.source(ev.Source.File, ev.Source.LAN),
		Frame: r.source(ev.FrameFile, ev.FrameLAN),
		Start: r.time(ev.StartTS), End: r.time(ev.EndTS),
		StartFrame: ev.StartFrame, EndFrame: ev.EndFrame, Count: ev.Count,
		Before: ev.Before, After: ev.After, Dt: ev.Dt,
		LostByCnt: ev.LostByCnt, LostByTime: ev.LostByTime, Seconds: ev.Seconds, SeqGap: ev.SeqGap,
		HasPhase: ev.HasPhase, Flags: ev.Flags.Names(), Channel: ev.Channel,
		ev: ev,
	}
	if ev.HasPhase {
		out.PhaseBefore, out.PhaseAfter = ev.PhaseBefore, ev.PhaseAfter
	}
	if ev.Stream != (analysis.StreamKey{}) {
		out.Src, out.HasSrc = MAC(ev.Stream.Src), true
		out.SrcVendor = r.vendor(ev.Stream.Src)
	}
	if k, ok := r.streamIndex(ev); ok {
		out.Stream = k
	}
	return out
}

// Events перебирает сохранённые события по порядку.
func (r *Report) Events() iter.Seq[Event] {
	return func(yield func(Event) bool) {
		for i := range r.res.Events {
			if !yield(r.Event(i)) {
				return
			}
		}
	}
}

// SeverityText — «ошибка», «предупреждение», «информация».
func (e *Event) SeverityText() string { return SeverityText(e.Severity) }

// SeverityText — серьёзность "E", "W", "I" по-русски.
func SeverityText(sev string) string {
	switch sev {
	case "E":
		return "ошибка"
	case "W":
		return "предупреждение"
	case "I":
		return "информация"
	default:
		return sev
	}
}

// flagTexts — флаги событий по-русски.
var flagTexts = map[string]string{
	"start_artifact":         "артефакт старта захвата",
	"sample_period_multiple": "кратно периоду отсчёта",
	"restart":                "перезапуск MU",
	"sync_lost":              "потеря синхронизации",
	"sync_restored":          "восстановление синхронизации",
	"phase_jump":             "скачок φ",
	"noasdu_change":          "смена noASDU",
	"appid_vlan_conflict":    "разные APPID/VLAN",
	"common_cause":           "общая причина: хост захвата или коммутатор",
}

// FlagsText — флаги по-русски через запятую.
func (e *Event) FlagsText() string {
	parts := make([]string, len(e.Flags))
	for i, f := range e.Flags {
		if t, ok := flagTexts[f]; ok {
			parts[i] = t
		} else {
			parts[i] = f
		}
	}
	return strings.Join(parts, ", ")
}

// Attr — атрибут события: подпись и значение.
type Attr struct {
	Name, Value string
}

// Attrs — основные значения события с подписями (для таблиц).
func (e *Event) Attrs() []Attr {
	if e.ev == nil {
		return nil
	}
	return eventAttrs(e.ev)
}

// AttrsText — Attrs строкой «подпись=значение; …».
func (e *Event) AttrsText() string { return attrsText(e.Attrs()) }

func attrsText(attrs []Attr) string {
	var b strings.Builder
	for i, a := range attrs {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(a.Name)
		b.WriteByte('=')
		b.WriteString(a.Value)
	}
	return b.String()
}

// eventAttrs — атрибуты по коду; значения — как в комментарии
// к analysis.Event.
func eventAttrs(ev *analysis.Event) []Attr {
	switch ev.Code {
	case analysis.CodeSmpCntGap, analysis.CodeStreamLost, analysis.CodeWholeSecondSkip,
		analysis.CodePublisherPause, analysis.CodeCaptureLoss:
		return gapAttrs(ev)
	case analysis.CodeSmpCntBack:
		return appendPhase(ev, []Attr{num("smpCnt до", ev.Before), num("smpCnt после", ev.After)})
	case analysis.CodeDuplicate, analysis.CodePRPDupLeak:
		return []Attr{num("smpCnt", ev.Before), dur("dt", ev.Dt)}
	case analysis.CodeCaptureTimeBack:
		return []Attr{{"dt", analysis.FormatPhase(ev.Dt)}}
	case analysis.CodeTimeJitter:
		return []Attr{dur("dt", ev.Dt), dur("dt мин", ev.Before), dur("dt макс", ev.After)}
	case analysis.CodeSyncChange:
		return []Attr{num("smpSynch до", ev.Before), num("smpSynch после", ev.After)}
	case analysis.CodeSmpCnt0Phase:
		return phaseAttrs(ev)
	case analysis.CodePRPLanMissing:
		return []Attr{num("smpCnt с", ev.Before), num("smpCnt по", ev.After), {"есть в LAN", ev.FrameLAN.String()}}
	case analysis.CodePRPSeqGap:
		return []Attr{num("SeqNr до", ev.Before), num("SeqNr после", ev.After), num("пропущено", int64(ev.SeqGap))}
	case analysis.CodeQuality, analysis.CodeDatasetSizeChange, analysis.CodeHSRLSDUBad:
		return datasetAttrs(ev)
	case analysis.CodeConfRevChange, analysis.CodeSmpSynchReserved, analysis.CodeSimulation,
		analysis.CodeVLANMissing, analysis.CodeVLANPriority, analysis.CodeAPPIDRange,
		analysis.CodeDstMACBad, analysis.CodeSvIDConflict, analysis.CodeMUAsync:
		return identityAttrs(ev)
	case analysis.CodePRPWrongLAN:
		want := "—"
		if ev.After != 0 {
			want = hex(ev.After)
		}
		return []Attr{{"LanId", hex(ev.Before)}, {"LanId сети файла", want}}
	case analysis.CodePRPLSDUBad:
		return []Attr{num("LSDUsize", ev.Before), num("ожидается", ev.After)}
	default:
		return formatAttrs(ev)
	}
}

// gapAttrs — атрибуты разрывов потока [PLAN, уточнения п. 1].
func gapAttrs(ev *analysis.Event) []Attr {
	a := []Attr{
		num("smpCnt до", ev.Before), num("smpCnt после", ev.After), dur("dt", ev.Dt),
		num("потеряно по smpCnt", ev.LostByCnt), num("потеряно по времени", ev.LostByTime),
	}
	if ev.Seconds != 0 {
		a = append(a, num("N с", int64(ev.Seconds)))
	}
	if ev.SeqGap != 0 {
		a = append(a, num("разрыв SeqNr", int64(ev.SeqGap)))
	}
	return appendPhase(ev, a)
}

func appendPhase(ev *analysis.Event, a []Attr) []Attr {
	if ev.HasPhase {
		a = append(a, Attr{"φ до", analysis.FormatPhase(ev.PhaseBefore)}, Attr{"φ после", analysis.FormatPhase(ev.PhaseAfter)})
	}
	return a
}

// phaseAttrs — SMPCNT0_PHASE: φ потока и группы, скачок или раскол группы.
func phaseAttrs(ev *analysis.Event) []Attr {
	switch {
	case ev.Flags.Has(analysis.FlagPhaseJump):
		return []Attr{phase("φ до", ev.Before), phase("φ после", ev.After), {"скачок", signed(ev.Dt)}}
	case ev.IsPhaseSplit():
		return []Attr{phase("φ подгруппы", ev.Before), phase("φ группы", ev.After), {"расхождение", signed(ev.Dt)}}
	default:
		return []Attr{phase("φ", ev.Before), phase("φ группы", ev.After), {"расхождение", signed(ev.Dt)}}
	}
}

// datasetAttrs — QUALITY, DATASET_SIZE_CHANGE, HSR_LSDU_BAD.
func datasetAttrs(ev *analysis.Event) []Attr {
	switch ev.Code {
	case analysis.CodeQuality:
		return []Attr{
			num("канал", int64(ev.Channel)),
			{"quality до", "0x" + strconv.FormatInt(ev.Before, 16)},
			{"quality после", "0x" + strconv.FormatInt(ev.After, 16)},
		}
	case analysis.CodeDatasetSizeChange:
		return []Attr{num("seqData до, байт", ev.Before), num("seqData после, байт", ev.After)}
	default:
		return []Attr{num("LSDUsize", ev.Before), num("ожидается", ev.After)}
	}
}

// formatAttrs — ошибки формата и SMPCNT_RANGE.
func formatAttrs(ev *analysis.Event) []Attr {
	switch ev.Code {
	case analysis.CodeSVLengthBad:
		return []Attr{num("Length", ev.Before), num("байт после EtherType", ev.After)}
	case analysis.CodeASDUFieldSize:
		return []Attr{{"тег", "0x" + strconv.FormatInt(ev.Before, 16)}, num("размер", ev.After)}
	case analysis.CodeNoASDUMismatch:
		if ev.Flags.Has(analysis.FlagNoASDUChange) {
			return []Attr{num("noASDU до", ev.Before), num("noASDU после", ev.After)}
		}
		return []Attr{num("noASDU заголовка", ev.Before), num("ASDU в кадре", ev.After)}
	default: // SMPCNT_RANGE и неизвестные коды
		return []Attr{num("частота", ev.Before), num("smpCnt", ev.After)}
	}
}

func num(name string, v int64) Attr    { return Attr{name, strconv.FormatInt(v, 10)} }
func hex(v int64) string               { return "0x" + strings.ToUpper(strconv.FormatInt(v, 16)) }
func dur(name string, ns int64) Attr   { return Attr{name, analysis.FormatDuration(ns)} }
func phase(name string, ns int64) Attr { return Attr{name, analysis.FormatPhase(ns)} }

// signed — FormatPhase с «+» у положительных.
func signed(ns int64) string {
	if ns > 0 {
		return "+" + analysis.FormatPhase(ns)
	}
	return analysis.FormatPhase(ns)
}
