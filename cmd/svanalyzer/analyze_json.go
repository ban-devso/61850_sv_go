package main

import (
	"bufio"
	"encoding/json"
	"io"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// JSON результата analyze. Модель отчётов этапа 3 появится в
// internal/report; до тех пор JSON строится здесь из analysis.Result.
// Метрики групп детекторов (counter, timing, sync, prp, phase, capture)
// выводятся как есть — имена полей (snake_case) задают теги json групп.

// analyzeTimeLayout — RFC 3339 в UTC с микросекундами (точность pcap).
const analyzeTimeLayout = "2006-01-02T15:04:05.000000Z"

// jsonTool — сведения о запуске.
type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// jsonFile — входной файл.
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
}

// jsonSource — источник наблюдения: индекс файла (−1 — объединённый поток
// A+B) и LAN: "none" (без RCT), "A", "B", "other", "A+B".
type jsonSource struct {
	File int    `json:"file"`
	LAN  string `json:"lan"`
}

// jsonStream — поток по одному источнику.
type jsonStream struct {
	SvID   string  `json:"svid"`
	Src    string  `json:"src"`
	Dst    string  `json:"dst"`
	APPID  string  `json:"appid"`
	VLANID *uint16 `json:"vlan_id"` // null — без тега 802.1Q
	// VLANPriority — priority первого тега; null — без тега.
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

	First   string `json:"first"`
	Last    string `json:"last"`
	FirstTS int64  `json:"first_ts"`
	LastTS  int64  `json:"last_ts"`
	// StartDelay и EndEarly — края потока в файле, нс [PLAN, уточнения п. 12].
	StartDelay int64 `json:"start_delay_ns"`
	EndEarly   int64 `json:"end_early_ns"`
	// SmpCnt0 — все моменты smpCnt = 0 [02, 3.5].
	SmpCnt0 analysis.SmpCntZeros `json:"smpcnt0"`

	Counter analysis.CounterMetrics `json:"counter"`
	Timing  analysis.TimingMetrics  `json:"timing"`
	Sync    analysis.SyncMetrics    `json:"sync"`
	PRP     analysis.PRPMetrics     `json:"prp"`
	Phase   analysis.PhaseMetrics   `json:"phase"`
	Capture analysis.CaptureMetrics `json:"capture"`
}

// jsonEvent — событие; для событий уровня файла svid и src пусты.
type jsonEvent struct {
	Code     analysis.Code     `json:"code"`
	Severity analysis.Severity `json:"severity"`
	Message  string            `json:"message"`
	SvID     string            `json:"svid,omitempty"`
	Src      string            `json:"src,omitempty"`
	Source   jsonSource        `json:"source"`
	// Frame — файл и LAN кадра начала (у объединённого потока A+B —
	// кадра, из которого взят отсчёт); start_frame — номер в этом файле.
	Frame      jsonSource          `json:"frame"`
	Start      string              `json:"start"`
	End        string              `json:"end"`
	StartTS    int64               `json:"start_ts"`
	EndTS      int64               `json:"end_ts"`
	StartFrame uint64              `json:"start_frame"`
	EndFrame   uint64              `json:"end_frame"`
	Count      uint32              `json:"count"`
	Before     int64               `json:"before"`
	After      int64               `json:"after"`
	DtNs       int64               `json:"dt_ns"`
	LostByCnt  int64               `json:"lost_by_cnt"`
	LostByTime int64               `json:"lost_by_time"`
	Seconds    int32               `json:"seconds"`
	SeqGap     int32               `json:"seq_gap"`
	Flags      analysis.EventFlags `json:"flags"`
	// PhaseBefore и PhaseAfter — φ участков потока до и после разрыва, нс;
	// null — не определены.
	PhaseBefore *int64 `json:"phase_before_ns"`
	PhaseAfter  *int64 `json:"phase_after_ns"`
}

// inputFile — входной файл analyze: путь и размер.
type inputFile struct {
	path string
	size int64
}

// writeResult пишет JSON результата в w. События выводятся по одному
// в строке, без промежуточного среза DTO: их может быть до миллиона.
func writeResult(w io.Writer, res *analysis.Result, inputs []inputFile) error {
	bw := bufio.NewWriterSize(w, dumpBufSize)
	jw := jsonWriter{w: bw}
	jw.raw("{\n\"tool\": ")
	jw.value(jsonTool{Name: "svanalyzer", Version: version})
	jw.raw(",\n\"files\": ")
	jw.value(filesJSON(res, inputs))
	jw.raw(",\n\"streams\": ")
	jw.value(streamsJSON(res))
	jw.raw(",\n\"counts\": ")
	jw.value(countsJSON(res))
	jw.raw(",\n\"overflow\": ")
	jw.value(res.Overflow)
	jw.raw(",\n\"events\": [")
	for i := range res.Events {
		if i > 0 {
			jw.raw(",")
		}
		jw.raw("\n")
		jw.value(eventJSON(&res.Events[i]))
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

func filesJSON(res *analysis.Result, inputs []inputFile) []jsonFile {
	out := make([]jsonFile, len(res.Files))
	for i := range res.Files {
		f := &res.Files[i]
		jf := jsonFile{
			Index: i, Name: f.Name,
			Frames: f.Frames, SVFrames: f.SVFrames,
			First: jsonTime(f.FirstTS), Last: jsonTime(f.LastTS),
			FirstTS: f.FirstTS, LastTS: f.LastTS,
			Backwards: f.Backwards,
			Timing:    f.Timing, Capture: f.Capture,
		}
		if i < len(inputs) {
			jf.Path, jf.Size = inputs[i].path, inputs[i].size
		}
		out[i] = jf
	}
	return out
}

func streamsJSON(res *analysis.Result) []jsonStream {
	out := make([]jsonStream, len(res.Streams))
	for i := range res.Streams {
		m := &res.Streams[i]
		js := jsonStream{
			SvID: m.Key.SvID, Src: macString(m.Key.Src), Dst: macString(m.Key.Dst),
			APPID:  appidString(m.Key.APPID),
			Source: sourceJSON(m.Source),
			Frames: m.Frames, ASDUs: m.ASDUs, NoASDU: m.NoASDU,
			Rate: m.Rate, RateBy: rateSourceName(m.RateBy), RateEstimate: m.RateEstimate,
			RateMismatch: m.RateMismatch, RateFlags: rateFlagNames(m.RateFlags), MaxSmpCnt: m.MaxSmpCnt,
			First: jsonTime(m.FirstTS), Last: jsonTime(m.LastTS), FirstTS: m.FirstTS, LastTS: m.LastTS,
			StartDelay: m.StartDelay, EndEarly: m.EndEarly,
			SmpCnt0: m.SmpCnt0,
			Counter: m.Counter, Timing: m.Timing, Sync: m.Sync, PRP: m.PRP, Phase: m.Phase, Capture: m.Capture,
		}
		if m.Key.VID != analysis.NoVLAN {
			vid := m.Key.VID
			js.VLANID = &vid
		}
		if m.VLANPriority >= 0 {
			prio := m.VLANPriority
			js.VLANPriority = &prio
		}
		out[i] = js
	}
	return out
}

// countsJSON — число событий по кодам (с учётом повторов и сверх лимита),
// только ненулевые; ключи — коды [02, 3.4].
func countsJSON(res *analysis.Result) map[analysis.Code]uint64 {
	m := make(map[analysis.Code]uint64)
	for c, n := range res.Counts {
		if n > 0 {
			m[analysis.Code(c)] = n //nolint:gosec // индекс — код
		}
	}
	return m
}

func eventJSON(ev *analysis.Event) jsonEvent {
	je := jsonEvent{
		Code: ev.Code, Severity: ev.Severity, Message: ev.Message(),
		SvID: ev.Stream.SvID, Source: sourceJSON(ev.Source),
		Frame: sourceJSON(analysis.Source{File: ev.FrameFile, LAN: ev.FrameLAN}),
		Start: jsonTime(ev.StartTS), End: jsonTime(ev.EndTS), StartTS: ev.StartTS, EndTS: ev.EndTS,
		StartFrame: ev.StartFrame, EndFrame: ev.EndFrame, Count: ev.Count,
		Before: ev.Before, After: ev.After, DtNs: ev.Dt,
		LostByCnt: ev.LostByCnt, LostByTime: ev.LostByTime, Seconds: ev.Seconds, SeqGap: ev.SeqGap,
		Flags: ev.Flags,
	}
	if ev.Stream != (analysis.StreamKey{}) {
		je.Src = macString(ev.Stream.Src)
	}
	if ev.HasPhase {
		je.PhaseBefore, je.PhaseAfter = &ev.PhaseBefore, &ev.PhaseAfter
	}
	return je
}

func sourceJSON(s analysis.Source) jsonSource {
	return jsonSource{File: s.File, LAN: lanJSON(s.LAN)}
}

func lanJSON(l analysis.LAN) string { return l.String() }

func rateSourceName(r analysis.RateSource) string {
	switch r {
	case analysis.RateSmpRate:
		return "smp_rate"
	case analysis.RateWrap:
		return "wrap"
	case analysis.RateInterval:
		return "interval"
	default:
		return "unknown"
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

// jsonTime — метка (нс Unix) в RFC 3339 UTC с микросекундами; 0 — "".
func jsonTime(ts int64) string {
	if ts == 0 {
		return ""
	}
	return time.Unix(0, ts).UTC().Format(analyzeTimeLayout)
}
