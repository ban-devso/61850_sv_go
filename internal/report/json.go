package report

import (
	"bufio"
	"encoding/json"
	"io"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// JSON отчёта, схема SchemaVersion. Времена — пара: строка RFC 3339 со
// смещением пояса отчёта и микросекундами («first») и метка в нс Unix
// («first_ts»); нулевая метка — пустая строка и 0. Длительности — нс
// (суффикс _ns). Группы метрик потока (counter, timing, sync, prp, phase,
// capture, identity) выводятся как есть — имена полей задают теги json analysis.

// jsonBufSize — буфер записи JSON и CSV.
const jsonBufSize = 256 << 10

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonZone struct {
	Name   string `json:"name"`
	Abbrev string `json:"abbrev"`
	Offset string `json:"offset"`
}

// jsonRun — сведения о запуске.
type jsonRun struct {
	AnalyzedAt   string   `json:"analyzed_at"`
	AnalyzedAtTS int64    `json:"analyzed_at_ts"`
	DurationNs   int64    `json:"duration_ns"`
	TimeZone     jsonZone `json:"timezone"`
}

type jsonFile struct {
	Index     int                         `json:"index"`
	Name      string                      `json:"name"`
	Path      string                      `json:"path"`
	Size      int64                       `json:"size"`
	Frames    uint64                      `json:"frames"`
	SVFrames  uint64                      `json:"sv_frames"`
	First     string                      `json:"first"`
	Last      string                      `json:"last"`
	FirstTS   int64                       `json:"first_ts"`
	LastTS    int64                       `json:"last_ts"`
	Backwards uint64                      `json:"backwards"`
	Timing    analysis.TimingFileMetrics  `json:"timing"`
	Capture   analysis.CaptureFileMetrics `json:"capture"`
	// Role — роль файла по имени интерфейса: "lan_a", "lan_b", "lre", "none".
	Role string `json:"role"`
}

// jsonSource — источник: индекс файла (−1 — объединённый поток A+B) и LAN:
// "none" (без RCT), "A", "B", "other", "A+B".
type jsonSource struct {
	File int    `json:"file"`
	LAN  string `json:"lan"`
}

// jsonSmpCnt0 — моменты smpCnt = 0: все, до analysis.SmpCntZerosMax.
type jsonSmpCnt0 struct {
	Count     uint64  `json:"count"`
	First     string  `json:"first"`
	FirstTS   int64   `json:"first_ts"`
	Last      string  `json:"last"`
	LastTS    int64   `json:"last_ts"`
	Times     []int64 `json:"times_ns"`
	Truncated bool    `json:"truncated"`
}

type jsonSeverity struct {
	E uint64 `json:"E"`
	W uint64 `json:"W"`
	I uint64 `json:"I"`
}

type jsonStream struct {
	Index     int    `json:"index"`
	SvID      string `json:"svid"`
	Src       string `json:"src"`
	SrcVendor string `json:"src_vendor"`
	Dst       string `json:"dst"`
	APPID     string `json:"appid"`
	// VLANID и VLANPriority — из тега первого кадра; null — без тега.
	VLANID       *int       `json:"vlan_id"`
	VLANPriority *int       `json:"vlan_priority"`
	Source       jsonSource `json:"source"`

	Frames uint64 `json:"frames"`
	ASDUs  uint64 `json:"asdus"`
	NoASDU int    `json:"noasdu"`

	Rate         int      `json:"rate"`
	RateBy       string   `json:"rate_by"`
	RateEstimate float64  `json:"rate_estimate"`
	RateMismatch bool     `json:"rate_mismatch"`
	RateFlags    []string `json:"rate_flags"`
	MaxSmpCnt    int      `json:"max_smpcnt"`

	First      string      `json:"first"`
	Last       string      `json:"last"`
	FirstTS    int64       `json:"first_ts"`
	LastTS     int64       `json:"last_ts"`
	StartDelay int64       `json:"start_delay_ns"`
	EndEarly   int64       `json:"end_early_ns"`
	SmpCnt0    jsonSmpCnt0 `json:"smpcnt0"`

	Counter analysis.CounterMetrics `json:"counter"`
	Timing  analysis.TimingMetrics  `json:"timing"`
	Sync    analysis.SyncMetrics    `json:"sync"`
	PRP     analysis.PRPMetrics     `json:"prp"`
	Phase   analysis.PhaseMetrics   `json:"phase"`
	Capture analysis.CaptureMetrics `json:"capture"`
	// Identity — конфигурация и идентификация (P1).
	Identity analysis.IdentityMetrics `json:"identity"`
	// Events — сохранённые события потока по серьёзности.
	Events jsonSeverity `json:"events"`
	// Dataset — quality каналов, размер датасета и HSR (P1).
	Dataset analysis.DatasetMetrics `json:"dataset"`
}

// jsonEvent — событие; у событий файла svid и src пусты, stream = −1.
type jsonEvent struct {
	Code      string     `json:"code"`
	Severity  string     `json:"severity"`
	Message   string     `json:"message"`
	Stream    int        `json:"stream"`
	SvID      string     `json:"svid,omitempty"`
	Src       string     `json:"src,omitempty"`
	SrcVendor string     `json:"src_vendor,omitempty"`
	Source    jsonSource `json:"source"`
	// Frame — файл и LAN кадра начала (у объединённого потока A+B — кадра,
	// из которого взят отсчёт); start_frame — номер в этом файле.
	Frame      jsonSource `json:"frame"`
	Start      string     `json:"start"`
	End        string     `json:"end"`
	StartTS    int64      `json:"start_ts"`
	EndTS      int64      `json:"end_ts"`
	StartFrame uint64     `json:"start_frame"`
	EndFrame   uint64     `json:"end_frame"`
	Count      uint32     `json:"count"`
	Before     int64      `json:"before"`
	After      int64      `json:"after"`
	DtNs       int64      `json:"dt_ns"`
	LostByCnt  int64      `json:"lost_by_cnt"`
	LostByTime int64      `json:"lost_by_time"`
	Seconds    int32      `json:"seconds"`
	SeqGap     int32      `json:"seq_gap"`
	Flags      []string   `json:"flags"`
	// PhaseBefore и PhaseAfter — φ участков до и после разрыва, нс; null —
	// не определены.
	PhaseBefore *int64 `json:"phase_before_ns"`
	PhaseAfter  *int64 `json:"phase_after_ns"`
	// Channel — канал seqData с 1 у QUALITY; 0 — событие не о канале.
	Channel int32 `json:"channel"`
}

// WriteJSON пишет отчёт в JSON. События выводятся по одному в строке, без
// промежуточного среза: их может быть до Config.MaxEvents.
func (r *Report) WriteJSON(w io.Writer) error {
	bw := bufio.NewWriterSize(w, jsonBufSize)
	jw := jsonWriter{w: bw}
	jw.raw("{\n\"schema_version\": ")
	jw.value(r.SchemaVersion)
	jw.raw(",\n\"tool\": ")
	jw.value(jsonTool(r.Tool))
	jw.raw(",\n\"run\": ")
	jw.value(jsonRun{
		AnalyzedAt: r.AnalyzedAt.RFC3339(), AnalyzedAtTS: r.AnalyzedAt.UnixNano(),
		DurationNs: int64(r.Duration), TimeZone: jsonZone(r.Zone),
	})
	jw.raw(",\n\"files\": ")
	jw.value(r.filesJSON())
	jw.raw(",\n\"streams\": [")
	for i := range r.Streams {
		if i > 0 {
			jw.raw(",")
		}
		jw.raw("\n")
		jw.value(streamJSON(&r.Streams[i]))
	}
	jw.raw("\n],\n\"counts\": ")
	jw.value(r.countsJSON())
	jw.raw(",\n\"counts_by_severity\": ")
	jw.value(jsonSeverity{E: r.Counts.E, W: r.Counts.W, I: r.Counts.I})
	jw.raw(",\n\"overflow\": ")
	jw.value(r.Overflow)
	jw.raw(",\n\"events\": [")
	for i := range r.res.Events {
		if i > 0 {
			jw.raw(",")
		}
		jw.raw("\n")
		ev := r.Event(i)
		jw.value(eventJSON(&ev))
	}
	jw.raw("\n]\n}\n")
	if jw.err != nil {
		return jw.err
	}
	return bw.Flush()
}

// jsonWriter пишет JSON по частям, запоминая первую ошибку.
type jsonWriter struct {
	w   *bufio.Writer
	err error
}

func (j *jsonWriter) raw(s string) {
	if j.err == nil {
		_, j.err = j.w.WriteString(s)
	}
}

func (j *jsonWriter) value(v any) {
	if j.err != nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		j.err = err
		return
	}
	_, j.err = j.w.Write(b)
}

func (r *Report) filesJSON() []jsonFile {
	out := make([]jsonFile, len(r.Files))
	for i := range r.Files {
		f := &r.Files[i]
		out[i] = jsonFile{
			Index: f.Index, Name: f.Name, Path: f.Path, Size: f.Size,
			Frames: f.Frames, SVFrames: f.SVFrames,
			First: f.First.RFC3339(), Last: f.Last.RFC3339(),
			FirstTS: f.First.UnixNano(), LastTS: f.Last.UnixNano(),
			Backwards: f.Backwards, Timing: f.fi.Timing, Capture: f.fi.Capture,
			Role: f.Role.String(),
		}
	}
	return out
}

func streamJSON(s *Stream) jsonStream {
	m := s.m
	js := jsonStream{
		Index: s.Index, SvID: s.ID.SvID, Src: s.ID.Src.String(), SrcVendor: s.ID.SrcVendor,
		Dst: s.ID.Dst.String(), APPID: s.ID.APPID.String(),
		Source: jsonSource{File: s.Source.File, LAN: s.Source.LAN},
		Frames: s.Format.Frames, ASDUs: s.Format.ASDUs, NoASDU: s.Format.NoASDU,
		Rate: s.Rate.Rate, RateBy: s.Rate.By, RateEstimate: s.Rate.Estimate,
		RateMismatch: s.Rate.Mismatch, RateFlags: s.Rate.Flags, MaxSmpCnt: s.Rate.WarmupMaxSmpCnt,
		First: s.Span.First.RFC3339(), Last: s.Span.Last.RFC3339(),
		FirstTS: s.Span.First.UnixNano(), LastTS: s.Span.Last.UnixNano(),
		StartDelay: int64(s.Span.StartDelay), EndEarly: int64(s.Span.EndEarly),
		SmpCnt0: jsonSmpCnt0{
			Count: s.SmpCnt0.Count,
			First: s.SmpCnt0.First.RFC3339(), FirstTS: s.SmpCnt0.First.UnixNano(),
			Last: s.SmpCnt0.Last.RFC3339(), LastTS: s.SmpCnt0.Last.UnixNano(),
			Times: s.SmpCnt0.Times, Truncated: s.SmpCnt0.Truncated,
		},
		Counter: m.Counter, Timing: m.Timing, Sync: m.Sync, PRP: m.PRP, Phase: m.Phase, Capture: m.Capture,
		Identity: m.Identity,
		Events:   jsonSeverity(s.Events), Dataset: m.Dataset,
	}
	if js.SmpCnt0.Times == nil {
		js.SmpCnt0.Times = []int64{}
	}
	if js.Dataset.Quality.Channels == nil {
		js.Dataset.Quality.Channels = []analysis.QualityChannel{}
	}
	if js.Dataset.Quality.Derived == nil {
		js.Dataset.Quality.Derived = []int{}
	}
	if s.ID.VLANID >= 0 {
		js.VLANID = &s.ID.VLANID
	}
	if s.ID.VLANPriority >= 0 {
		js.VLANPriority = &s.ID.VLANPriority
	}
	return js
}

// countsJSON — число событий по кодам, только ненулевые.
func (r *Report) countsJSON() map[string]uint64 {
	m := make(map[string]uint64, len(r.Counts.ByCode))
	for _, c := range r.Counts.ByCode {
		m[c.Code] = c.Total
	}
	return m
}

func eventJSON(ev *Event) jsonEvent {
	je := jsonEvent{
		Code: ev.Code, Severity: ev.Severity, Message: ev.Message, Stream: ev.Stream,
		SvID: ev.SvID, SrcVendor: ev.SrcVendor,
		Source: jsonSource{File: ev.Source.File, LAN: ev.Source.LAN},
		Frame:  jsonSource{File: ev.Frame.File, LAN: ev.Frame.LAN},
		Start:  ev.Start.RFC3339(), End: ev.End.RFC3339(),
		StartTS: ev.Start.UnixNano(), EndTS: ev.End.UnixNano(),
		StartFrame: ev.StartFrame, EndFrame: ev.EndFrame, Count: ev.Count,
		Before: ev.Before, After: ev.After, DtNs: ev.Dt,
		LostByCnt: ev.LostByCnt, LostByTime: ev.LostByTime, Seconds: ev.Seconds, SeqGap: ev.SeqGap,
		Flags: ev.Flags, Channel: ev.Channel,
	}
	if ev.HasSrc {
		je.Src = ev.Src.String()
	}
	if ev.HasPhase {
		je.PhaseBefore, je.PhaseAfter = &ev.PhaseBefore, &ev.PhaseAfter
	}
	return je
}
