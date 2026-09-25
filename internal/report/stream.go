package report

import (
	"strconv"
	"strings"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// Stream — поток по одному источнику: метрики P0 [02, 3.5] в виде для
// таблиц. Полные группы метрик (гистограмма интервалов, участки φ и т.п.)
// выводит JSON.
type Stream struct {
	Index   int
	ID      StreamID
	Source  Source
	Format  Format
	Rate    Rate
	SmpCnt  SmpCnt
	Sync    Sync
	Phase   Phase
	Timing  Timing
	PRP     PRP
	Span    Span
	SmpCnt0 SmpCnt0
	Capture Capture
	// Identity — конфигурация и идентификация (P1).
	Identity Identity
	// Events — сохранённые события потока по серьёзности (при Overflow —
	// не все).
	Events SeverityCounts
	// Quality — quality каналов и размер датасета, HSR — тег HSR (P1).
	Quality Quality
	HSR     HSR

	m *analysis.StreamMetrics
}

// Quality — quality каналов seqData [02, 3.1 п. 9] и смены размера
// датасета. Счётчики по каналам и признакам — в JSON (dataset.quality).
// У объединённого потока A+B quality не разбирается (ASDUs = 0).
type Quality struct {
	// ASDUs — ASDU с разобранным quality.
	ASDUs uint64
	// InvalidShare и QuestionableShare — доли ASDU, где хотя бы у одного
	// канала validity invalid (или reserved) / questionable.
	InvalidShare, QuestionableShare float64
	// Attrs — признаки, встречавшиеся в потоке, через пробел в порядке
	// битов («invalid test»); "" — все каналы good без флагов.
	Attrs string
	// Derived — номера каналов с derived (с 1) через запятую («4, 8»).
	Derived string
	// Changes — событий QUALITY до агрегации; SizeChanges — смен размера
	// seqData без смены confRev (DATASET_SIZE_CHANGE).
	Changes, SizeChanges uint64
}

// HSR — тег HSR кадров потока [05, 6.2].
type HSR struct {
	Frames  uint64 // кадров с тегом HSR; 0 — HSR нет
	LSDUBad uint64 // из них с неверным LSDUsize (HSR_LSDU_BAD)
}

// StreamID — идентификация потока [02, 3.2].
type StreamID struct {
	SvID      string
	Src       MAC
	SrcVendor string // производитель по OUI; "" — не известен
	Dst       MAC
	APPID     APPID
	// VLANID и VLANPriority — из тега 802.1Q первого кадра; −1 — без тега.
	VLANID       int
	VLANPriority int
}

// Format — формат кадров потока.
type Format struct {
	// NoASDU — ASDU в кадре по началу потока (буфер прогрева, как «из
	// первого кадра» legacy); NoASDUMin, NoASDUMax — по всему потоку,
	// NoASDUChanges — смен между соседними кадрами.
	NoASDU        int
	NoASDUMin     int
	NoASDUMax     int
	NoASDUChanges uint64
	Frames        uint64
	ASDUs         uint64
	// Tags — теги ASDU через пробел («80 82 83 85 87»); TagsVaried — набор
	// менялся.
	Tags       string
	TagsVaried bool
	// ChannelsMin и ChannelsMax — каналов в seqData.
	ChannelsMin, ChannelsMax int
	// Наличие полей хотя бы в одном ASDU.
	HasSmpRate, HasRefrTm, HasGmIdentity bool
	ConfRevFirst, ConfRevLast            uint32
	// Проблемы формата: SV_LENGTH_BAD, ASDU_FIELD_SIZE, NOASDU_MISMATCH.
	LengthBad, FieldSize, NoASDUMismatch uint64
}

// Rate — номинальная частота и её вывод [02, 3.3].
type Rate struct {
	Rate int // отсчётов в секунду; 0 — не определена
	// By — источник вывода: "smp_rate", "wrap", "interval", "unknown";
	// ByText — он же по-русски.
	By     string
	ByText string
	// Estimate — оценка noASDU / медиана dt, отсч./с.
	Estimate float64
	// Mismatch — оценки по smpCnt и по dt расходятся больше порога
	// [PLAN, уточнения п. 5].
	Mismatch bool
	// Flags — уточнения: "no_wrap", "snapped", "smprate_unused", "confirmed".
	Flags []string
	// WarmupMaxSmpCnt — max smpCnt в буфере прогрева.
	WarmupMaxSmpCnt int
}

// SmpCnt — счётчик отсчётов.
type SmpCnt struct {
	Min, Max int
	// OrderOK — нет шагов назад, дублей и разрывов по счётчику.
	OrderOK bool
	// Gaps — разрывов по счётчику, Backs — шагов назад (из них Restarts —
	// перезапуски MU), Duplicates — дублей, OutOfRange — smpCnt ≥ частоты.
	Gaps, Backs, Restarts, Duplicates, OutOfRange uint64
}

// OrderText — «корректен» или «нарушен» (колонка «Порядок smpCnt» legacy).
func (c SmpCnt) OrderText() string {
	if c.OrderOK {
		return "корректен"
	}
	return "нарушен"
}

// Индексы Sync.Time.
const (
	SyncNone   = 0 // smpSynch = 0 — нет синхронизации
	SyncLocal  = 1 // 1 — локальный источник
	SyncGlobal = 2 // 2 — глобальный источник
	SyncOther  = analysis.SyncStates - 1
)

// Sync — smpSynch [05, 1.3].
type Sync struct {
	First, Last uint8 // первого и последнего ASDU
	Changes     uint64
	// Time — время с smpSynch = 0, 1, 2 и прочими (индексы SyncNone…SyncOther).
	Time [analysis.SyncStates]time.Duration
}

// Phase — фаза smpCnt = 0 относительно часов захвата φ [05, 11.5].
type Phase struct {
	// Samples — кадров с φ (smpSynch ≠ 0); 0 — φ нет, остальные поля пусты.
	Samples uint64
	// Median — медиана в [0, 1 с); Min, Max — крайние, развёрнутые около
	// медианы.
	Median, Min, Max time.Duration
	Jumps            uint32 // скачков φ (SMPCNT0_PHASE с флагом phase_jump)
	// Segments — участки φ между разрывами потока [PLAN, уточнения п. 6].
	Segments []PhaseSegment
}

// PhaseSegment — участок φ между разрывами.
type PhaseSegment struct {
	Start, End           Time
	StartFrame, EndFrame uint64
	Samples              uint64
	Median               time.Duration // в (−0,5 с; 0,5 с]
}

// Timing — интервалы между кадрами и паузы [02, 3.5].
type Timing struct {
	// Intervals — интервалов в статистике (без пауз и меток назад).
	Intervals                  uint64
	DtMin, DtP50, DtP99, DtMax time.Duration
	Jitter                     uint64 // переходов выше порога TIME_JITTER
	// Pauses — пауз (dt > k·Δt_frame); PauseTime — суммарное время без
	// потока; WholeSecondPauses — пауз в целые секунды.
	Pauses            uint64
	PauseTime         time.Duration
	WholeSecondPauses uint64
	// NegativeDt — переходов с отрицательным dt (метка назад).
	NegativeDt uint64
}

// PRP — резервирование PRP [02, 3.5].
type PRP struct {
	RCT bool // кадры несут RCT
	// LANs — где встречался ключ потока: "A", "B", "A+B", "other", "none".
	LANs string
	A, B PRPLAN
	// WrongLAN — кадров с LanId не A/B.
	WrongLAN uint64
	// Pairs — отсчётов объединённого потока, пришедших по обеим LAN; OnlyA,
	// OnlyB — только по одной; OneLANShare — доля таких от ASDU.
	Pairs, OnlyA, OnlyB uint64
	OneLANShare         float64
}

// PRPLAN — метрики одной LAN.
type PRPLAN struct {
	Frames  uint64 // кадров потока по LAN
	SeqGaps uint64 // разрывов SeqNr
	SeqLost uint64 // пропущено SeqNr
	LSDUBad uint64 // кадров с неверным LSDUsize
}

// Span — время потока в файле [PLAN, уточнения п. 12].
type Span struct {
	First, Last Time // первый и последний кадр
	// StartDelay — от первого кадра файла до начала потока, EndEarly — от
	// конца потока до последнего кадра файла.
	StartDelay, EndEarly time.Duration
}

// SmpCnt0 — моменты smpCnt = 0 [02, 3.5 P0]. В таблицах — число, первый
// и последний; полный список Times — только в JSON.
type SmpCnt0 struct {
	Count       uint64
	First, Last Time
	Times       []int64 // нс Unix; до analysis.SmpCntZerosMax
	Truncated   bool    // Times содержит не все моменты
}

// Capture — потери захвата.
type Capture struct {
	Losses uint64 // разрывов, признанных CAPTURE_LOSS
	// StartArtifact — среди них артефакт старта захвата [02, 3.5].
	StartArtifact bool
}

// SeverityCounts — число событий по серьёзности.
type SeverityCounts struct {
	E, W, I uint64
}

func (r *Report) buildStreams() []Stream {
	out := make([]Stream, len(r.res.Streams))
	r.index = make(map[streamRef]int, len(r.res.Streams))
	for i := range r.res.Streams {
		m := &r.res.Streams[i]
		r.index[streamRef{m.Key, m.Source}] = i
		out[i] = Stream{
			Index:    i,
			ID:       r.streamID(m),
			Source:   r.source(m.Source.File, m.Source.LAN),
			Format:   newFormat(m),
			Rate:     newRate(m),
			SmpCnt:   newSmpCnt(&m.Counter),
			Sync:     newSync(&m.Sync),
			Phase:    r.newPhase(&m.Phase),
			Timing:   newTiming(&m.Timing),
			PRP:      newPRP(&m.PRP),
			Span:     r.newSpan(m),
			SmpCnt0:  r.newSmpCnt0(&m.SmpCnt0),
			Capture:  Capture{Losses: m.Capture.Losses, StartArtifact: m.Capture.StartArtifact},
			Quality:  newQuality(&m.Dataset),
			HSR:      HSR{Frames: m.Dataset.HSR.Frames, LSDUBad: m.Dataset.HSR.LSDUBad},
			Identity: newIdentity(&m.Identity),
			m:        m,
		}
	}
	return out
}

func (r *Report) streamID(m *analysis.StreamMetrics) StreamID {
	id := StreamID{
		SvID: m.Key.SvID, Src: MAC(m.Key.Src), SrcVendor: r.vendor(m.Key.Src),
		Dst: MAC(m.Key.Dst), APPID: APPID(m.Key.APPID),
		VLANID: -1, VLANPriority: -1,
	}
	if m.Key.VID != analysis.NoVLAN {
		id.VLANID = int(m.Key.VID)
	}
	if m.VLANPriority >= 0 {
		id.VLANPriority = m.VLANPriority
	}
	return id
}

func newFormat(m *analysis.StreamMetrics) Format {
	c := &m.Counter
	return Format{
		NoASDU: m.NoASDU, NoASDUMin: c.NoASDUMin, NoASDUMax: c.NoASDUMax, NoASDUChanges: c.NoASDUChanges,
		Frames: m.Frames, ASDUs: m.ASDUs,
		Tags: c.Tags.String(), TagsVaried: c.TagsVaried,
		ChannelsMin: c.ChannelsMin, ChannelsMax: c.ChannelsMax,
		HasSmpRate: c.HasSmpRate, HasRefrTm: c.HasRefrTm, HasGmIdentity: c.HasGmIdentity,
		ConfRevFirst: c.ConfRevFirst, ConfRevLast: c.ConfRevLast,
		LengthBad: c.Format.LengthBad, FieldSize: c.Format.FieldSize, NoASDUMismatch: c.Format.NoASDUMismatch,
	}
}

func newRate(m *analysis.StreamMetrics) Rate {
	by, text := rateSource(m.RateBy)
	return Rate{
		Rate: m.Rate, By: by, ByText: text, Estimate: m.RateEstimate,
		Mismatch: m.RateMismatch, Flags: rateFlagNames(m.RateFlags), WarmupMaxSmpCnt: m.MaxSmpCnt,
	}
}

func newSmpCnt(c *analysis.CounterMetrics) SmpCnt {
	return SmpCnt{
		Min: c.MinSmpCnt, Max: c.MaxSmpCnt, OrderOK: c.OrderOK,
		Gaps: c.Gaps, Backs: c.Backs, Restarts: c.Restarts, Duplicates: c.Duplicates, OutOfRange: c.OutOfRange,
	}
}

func newSync(s *analysis.SyncMetrics) Sync {
	return Sync{First: s.First, Last: s.Last, Changes: s.Changes, Time: s.Time}
}

func (r *Report) newPhase(p *analysis.PhaseMetrics) Phase {
	out := Phase{
		Samples: p.Samples, Median: time.Duration(p.Median), Min: time.Duration(p.Min), Max: time.Duration(p.Max),
		Jumps:    p.Jumps,
		Segments: make([]PhaseSegment, len(p.Segments)),
	}
	for i, s := range p.Segments {
		out.Segments[i] = PhaseSegment{
			Start: r.time(s.StartTS), End: r.time(s.EndTS),
			StartFrame: s.StartFrame, EndFrame: s.EndFrame,
			Samples: s.Samples, Median: time.Duration(s.Median),
		}
	}
	return out
}

func newTiming(t *analysis.TimingMetrics) Timing {
	return Timing{
		Intervals: t.Intervals,
		DtMin:     time.Duration(t.DtMin), DtP50: time.Duration(t.DtP50),
		DtP99: time.Duration(t.DtP99), DtMax: time.Duration(t.DtMax),
		Jitter: t.Jitter, Pauses: t.Pauses, PauseTime: time.Duration(t.PauseTime),
		WholeSecondPauses: t.WholeSecondPauses, NegativeDt: t.NegativeDt,
	}
}

func newPRP(p *analysis.PRPMetrics) PRP {
	lan := func(l *analysis.PRPLANMetrics) PRPLAN {
		return PRPLAN{Frames: l.Frames, SeqGaps: l.SeqGaps, SeqLost: l.SeqLost, LSDUBad: l.LSDUBad}
	}
	return PRP{
		RCT: p.RCT, LANs: p.LANs.String(), A: lan(&p.A), B: lan(&p.B),
		WrongLAN: p.WrongLAN, Pairs: p.Pairs, OnlyA: p.OnlyA, OnlyB: p.OnlyB, OneLANShare: p.OneLANShare,
	}
}

func (r *Report) newSpan(m *analysis.StreamMetrics) Span {
	return Span{
		First: r.time(m.FirstTS), Last: r.time(m.LastTS),
		StartDelay: time.Duration(m.StartDelay), EndEarly: time.Duration(m.EndEarly),
	}
}

func (r *Report) newSmpCnt0(z *analysis.SmpCntZeros) SmpCnt0 {
	return SmpCnt0{Count: z.Count, First: r.time(z.First), Last: r.time(z.Last), Times: z.Times, Truncated: z.Truncated}
}

func newQuality(d *analysis.DatasetMetrics) Quality {
	q := &d.Quality
	var attrs []string
	for a := range analysis.NumQualityAttrs {
		if q.Attrs[a] != 0 {
			attrs = append(attrs, analysis.QualityAttr(a).String()) //nolint:gosec // < NumQualityAttrs
		}
	}
	derived := make([]string, len(q.Derived))
	for i, c := range q.Derived {
		derived[i] = strconv.Itoa(c)
	}
	return Quality{
		ASDUs: q.ASDUs, InvalidShare: q.InvalidShare(), QuestionableShare: q.QuestionableShare(),
		Attrs: strings.Join(attrs, " "), Derived: strings.Join(derived, ", "),
		Changes: q.Changes, SizeChanges: d.SizeChanges,
	}
}

// rateSource — имя источника частоты для JSON и текст для таблиц.
func rateSource(r analysis.RateSource) (name, text string) {
	switch r {
	case analysis.RateSmpRate:
		return "smp_rate", "поле smpRate"
	case analysis.RateWrap:
		return "wrap", "перенос smpCnt"
	case analysis.RateInterval:
		return "interval", "по интервалам кадров"
	default:
		return "unknown", "не определена"
	}
}

// rateFlagNames — имена флагов вывода частоты; без флагов — [].
func rateFlagNames(f analysis.RateFlags) []string {
	names := []string{}
	for _, x := range []struct {
		flag analysis.RateFlags
		name string
	}{
		{analysis.RateNoWrap, "no_wrap"},
		{analysis.RateSnapped, "snapped"},
		{analysis.RateSmpRateUnused, "smprate_unused"},
		{analysis.RateConfirmed, "confirmed"},
	} {
		if f&x.flag != 0 {
			names = append(names, x.name)
		}
	}
	return names
}

// Identity — конфигурация и идентификация потока [02, 3.4 P1].
type Identity struct {
	SimulateFrames   uint64 // кадров с битом Simulate
	ConfRevChanges   uint64 // смен confRev
	SmpSynchReserved uint64 // ASDU с резервным smpSynch 3, 4, 255
	// GmIdentities — gmIdentity при smpSynch = 2 («00:1b:19:ff:fe:00:00:01»),
	// GmTruncated — были и другие.
	GmIdentities []string
	GmTruncated  bool
}

func newIdentity(m *analysis.IdentityMetrics) Identity {
	out := Identity{
		SimulateFrames: m.SimulateFrames, ConfRevChanges: m.ConfRevChanges,
		SmpSynchReserved: m.SmpSynchReserved, GmTruncated: m.GmTruncated,
		GmIdentities: make([]string, len(m.GmIdentities)),
	}
	for i, g := range m.GmIdentities {
		out.GmIdentities[i] = g.String()
	}
	return out
}
