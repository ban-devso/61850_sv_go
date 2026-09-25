package web

import (
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// Этап 6 [06, «Этап 6»]: осциллограмма, RMS и частота, векторы, сравнение
// потоков и фрагмент pcap. Всё считается по запросу из файлов анализа
// (файлы с диска или временная копия загрузки).

// num — число JSON: NaN — null, остальное округляется до 1e-6 (масштаб
// 9-2LE даёт хвосты разрядов вида 141.42000000000002).
type num float64

func (n num) MarshalJSON() ([]byte, error) {
	return appendNum(nil, float64(n)), nil
}

func appendNum(b []byte, v float64) []byte {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return append(b, "null"...)
	}
	return strconv.AppendFloat(b, math.Round(v*1e6)/1e6, 'f', -1, 64)
}

// nums — массив чисел JSON (NaN — null).
type nums []float64

func (v nums) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, 8*len(v)+2)
	b = append(b, '[')
	for i, x := range v {
		if i > 0 {
			b = append(b, ',')
		}
		b = appendNum(b, x)
	}
	return append(b, ']'), nil
}

// numsOf — каналы рядов.
func numsOf(v [][]float64) []nums {
	out := make([]nums, len(v))
	for i := range v {
		out[i] = v[i]
	}
	return out
}

// nullInts — целые JSON, отрицательные — null.
type nullInts[T int16 | int32] []T

func (v nullInts[T]) MarshalJSON() ([]byte, error) {
	return appendInt8s(nil, "", v)[4:], nil // без префикса `,"":`
}

// frames — номера кадров, 0 — null.
type frames []uint64

func (v frames) MarshalJSON() ([]byte, error) {
	b := []byte{'['}
	for i, f := range v {
		if i > 0 {
			b = append(b, ',')
		}
		if f == 0 {
			b = append(b, "null"...)
			continue
		}
		b = strconv.AppendUint(b, f, 10)
	}
	return append(b, ']'), nil
}

// channelJSON — канал датасета.
type channelJSON struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Unit  string `json:"unit"`
	Phase string `json:"phase"`
}

func channelsJSON(chs []analysis.Channel) []channelJSON {
	out := make([]channelJSON, len(chs))
	for i, c := range chs {
		out[i] = channelJSON{Index: c.Index, Name: c.Name, Unit: c.Unit, Phase: c.Phase}
	}
	return out
}

// scaleNote — оговорка о масштабе 9-2LE [02, 3.1 п. 8].
const scaleNote = "масштаб 9-2LE (ток 1 мА, напряжение 10 мВ на единицу) — допущение: " +
	"без SCL тип каналов неизвестен"

func scaleNoteOf(scaled bool) string {
	if scaled {
		return scaleNote
	}
	return ""
}

// filesEntry находит завершённый анализ с файлами для перечитывания;
// иначе пишет 404, 409. release — освободить файлы после запроса.
func (s *Server) filesEntry(w http.ResponseWriter, r *http.Request) (
	e *entry, res *analysis.Result, open analysis.FileOpener, formats []capture.Format, release func(),
) {
	e, res, _, _ = s.doneEntry(w, r)
	if e == nil {
		return nil, nil, nil, nil, nil
	}
	open, formats, release, ok := e.useFiles()
	if !ok {
		writeError(w, http.StatusConflict, "нет данных файла: анализ загрузки без временной копии "+
			"(serve --no-temp-copy или ошибка записи копии) — осциллограмма и фрагмент недоступны")
		return nil, nil, nil, nil, nil
	}
	return e, res, open, formats, release
}

// writeAnalysisError пишет ошибку запроса по отсчётам: 400 — параметры,
// 409 — нет файла, 500 — прочее.
func writeAnalysisError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, analysis.ErrBadStream), errors.Is(err, analysis.ErrBadRange),
		errors.Is(err, analysis.ErrSpanTooLong), errors.Is(err, analysis.ErrBadQuery):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, analysis.ErrNoFile):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// params — разбор параметров запроса с первой ошибкой.
type params struct {
	v   url.Values
	err error
}

func (p *params) fail(format string, a ...any) {
	if p.err == nil {
		p.err = fmt.Errorf(format, a...)
	}
}

// int64 — целое name; required — обязательный.
func (p *params) int64(name string, required bool) int64 {
	s := p.v.Get(name)
	if s == "" {
		if required {
			p.fail("%s: обязательный параметр", name)
		}
		return 0
	}
	x, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		p.fail("%s: ожидается целое число, получено %q", name, s)
	}
	return x
}

// int — целое name или def.
func (p *params) int(name string, def int, required bool) int {
	if p.v.Get(name) == "" && !required {
		return def
	}
	x := p.int64(name, required)
	if x < math.MinInt32 || x > math.MaxInt32 {
		p.fail("%s: число вне диапазона", name)
	}
	return int(x)
}

// raw — параметр raw (без масштаба 9-2LE): 0/1 или false/true.
func (p *params) raw() bool {
	switch s := p.v.Get("raw"); s {
	case "", "0", "false":
		return false
	case "1", "true":
		return true
	default:
		p.fail("raw: ожидается 0 или 1, получено %q", s)
		return false
	}
}

// interval — from и to (обязательные).
func (p *params) interval() (from, to int64) {
	return p.int64("from", true), p.int64("to", true)
}

func (s *Server) handleWaveform(w http.ResponseWriter, r *http.Request) {
	e, res, open, _, release := s.filesEntry(w, r)
	if e == nil {
		return
	}
	defer release()
	p := &params{v: r.URL.Query()}
	q := analysis.WaveQuery{Stream: p.int("stream", 0, true), Px: p.int("px", 0, false), Raw: p.raw(), Open: open}
	q.From, q.To = p.interval()
	if p.err != nil {
		writeError(w, http.StatusBadRequest, p.err.Error())
		return
	}
	d, err := res.Waveform(r.Context(), q)
	if err != nil {
		writeAnalysisError(w, err)
		return
	}
	out := struct {
		Stream     int             `json:"stream"`
		DataStream int             `json:"data_stream"`
		From       int64           `json:"from"`
		To         int64           `json:"to"`
		Rate       int             `json:"rate"`
		NoASDU     int             `json:"no_asdu"`
		Scaled     bool            `json:"scaled"`
		ScaleNote  string          `json:"scale_note,omitempty"`
		Channels   []channelJSON   `json:"channels"`
		Samples    int             `json:"samples"`
		BucketNs   int64           `json:"bucket_ns"`
		X          []int64         `json:"x"`
		Min        []nums          `json:"min"`
		Max        []nums          `json:"max"`
		Quality    nullInts[int16] `json:"quality"`
		SmpCnt     nullInts[int32] `json:"smp_cnt,omitempty"`
		Frame      frames          `json:"frame,omitempty"`
	}{
		d.Stream, d.Data, d.From, d.To, d.Rate, d.NoASDU, d.Scaled, scaleNoteOf(d.Scaled),
		channelsJSON(d.Channels), d.Samples, d.BucketNs, nonNil(d.X), numsOf(d.Min), numsOf(d.Max),
		d.Quality, d.SmpCnt, d.Frame,
	}
	if d.BucketNs > 0 {
		out.SmpCnt, out.Frame = nil, nil
	} else if out.SmpCnt == nil {
		out.SmpCnt, out.Frame = nullInts[int32]{}, frames{}
	}
	writeJSON(w, http.StatusOK, out)
}

// nonNil — пустой срез вместо nil (в JSON — [], а не null).
func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (s *Server) handleRMS(w http.ResponseWriter, r *http.Request) {
	e, res, open, _, release := s.filesEntry(w, r)
	if e == nil {
		return
	}
	defer release()
	p := &params{v: r.URL.Query()}
	q := analysis.RMSQuery{
		Stream: p.int("stream", 0, true), Px: p.int("px", 0, false), Raw: p.raw(),
		Grid: p.int("grid", 0, false), Ref: p.int("ref", -1, false), Open: open,
	}
	q.From, q.To = p.interval()
	if p.err != nil {
		writeError(w, http.StatusBadRequest, p.err.Error())
		return
	}
	d, err := res.RMS(r.Context(), q)
	if err != nil {
		writeAnalysisError(w, err)
		return
	}
	type freqJSON struct {
		Ref      int     `json:"ref"`
		X        []int64 `json:"x"`
		Hz       nums    `json:"hz"`
		Mean     num     `json:"mean"`
		Min      num     `json:"min"`
		Max      num     `json:"max"`
		Rejected int     `json:"rejected"`
	}
	f := &d.Freq
	writeJSON(w, http.StatusOK, struct {
		Stream     int           `json:"stream"`
		DataStream int           `json:"data_stream"`
		From       int64         `json:"from"`
		To         int64         `json:"to"`
		Rate       int           `json:"rate"`
		Grid       int           `json:"grid"`
		Window     int           `json:"window"`
		Scaled     bool          `json:"scaled"`
		ScaleNote  string        `json:"scale_note,omitempty"`
		Channels   []channelJSON `json:"channels"`
		BucketNs   int64         `json:"bucket_ns"`
		X          []int64       `json:"x"`
		Min        []nums        `json:"min"`
		Max        []nums        `json:"max"`
		Mean       nums          `json:"mean"`
		Freq       freqJSON      `json:"freq"`
	}{
		d.Stream, d.Data, d.From, d.To, d.Rate, d.Grid, d.Window, d.Scaled, scaleNoteOf(d.Scaled),
		channelsJSON(d.Channels), d.BucketNs, nonNil(d.X), numsOf(d.Min), numsOf(d.Max), nonNil(d.Mean),
		freqJSON{f.Ref, nonNil(f.X), nonNil(f.Hz), num(f.Mean), num(f.Min), num(f.Max), f.Rejected},
	})
}

// parseRef разбирает ref=stream:channel (канал с 0; «stream:» или
// «:channel» — умолчание части).
func parseRef(s string) (analysis.ChannelRef, error) {
	ref := analysis.ChannelRef{Stream: -1, Channel: -1}
	if s == "" {
		return ref, nil
	}
	st, ch, ok := strings.Cut(s, ":")
	bad := fmt.Errorf("ref: ожидается поток:канал (канал с 0), получено %q", s)
	var err error
	if st != "" {
		if ref.Stream, err = strconv.Atoi(st); err != nil || ref.Stream < 0 {
			return ref, bad
		}
	}
	if ok && ch != "" {
		if ref.Channel, err = strconv.Atoi(ch); err != nil || ref.Channel < 0 {
			return ref, bad
		}
	}
	return ref, nil
}

// parseStreams разбирает список потоков через запятую.
func parseStreams(s string) ([]int, error) {
	if s == "" {
		return nil, errors.New("stream: обязательный параметр (индексы потоков через запятую)")
	}
	var out []int
	for f := range strings.SplitSeq(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil {
			return nil, fmt.Errorf("stream: ожидается индекс потока, получено %q", f)
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Server) handlePhasors(w http.ResponseWriter, r *http.Request) {
	e, res, open, _, release := s.filesEntry(w, r)
	if e == nil {
		return
	}
	defer release()
	v := r.URL.Query()
	p := &params{v: v}
	q := analysis.PhasorQuery{
		At: p.int64("at", true), Periods: p.int("periods", 1, false), Grid: p.int("grid", 0, false),
		Raw: p.raw(), Open: open,
	}
	switch b := v.Get("basis"); b {
	case "", "smpcnt":
	case "frame":
		q.Basis = analysis.BasisFrame
	default:
		p.fail("basis: ожидается smpcnt или frame, получено %q", b)
	}
	var err error
	if q.Streams, err = parseStreams(v.Get("stream")); err != nil {
		p.fail("%v", err)
	}
	if q.Ref, err = parseRef(v.Get("ref")); err != nil {
		p.fail("%v", err)
	}
	if p.err != nil {
		writeError(w, http.StatusBadRequest, p.err.Error())
		return
	}
	d, err := res.Phasors(r.Context(), q)
	if err != nil {
		writeAnalysisError(w, err)
		return
	}
	type streamJSON struct {
		Stream     int           `json:"stream"`
		DataStream int           `json:"data_stream"`
		SvID       string        `json:"sv_id"`
		Synced     bool          `json:"synced"`
		PhaseUs    num           `json:"phase_us"`
		Scaled     bool          `json:"scaled"`
		Channels   []channelJSON `json:"channels"`
		Samples    int           `json:"samples"`
		Expected   int           `json:"expected"`
		Mag        nums          `json:"mag"`
		Angle      nums          `json:"angle"`
		RawAngle   nums          `json:"raw_angle"`
		Error      string        `json:"error,omitempty"`
	}
	streams := make([]streamJSON, len(d.Streams))
	for i := range d.Streams {
		ps := &d.Streams[i]
		streams[i] = streamJSON{
			ps.Stream, ps.Data, ps.SvID, ps.Synced, num(ps.PhaseUs), ps.Scaled, channelsJSON(ps.Channels),
			ps.Samples, ps.Expected, ps.Mag, ps.Angle, ps.RawAngle, ps.Error,
		}
	}
	type refJSON struct {
		Stream  int `json:"stream"`
		Channel int `json:"channel"`
	}
	writeJSON(w, http.StatusOK, struct {
		At       int64        `json:"at"`
		WindowNs int64        `json:"window_ns"`
		Grid     int          `json:"grid"`
		Periods  int          `json:"periods"`
		Basis    string       `json:"basis"`
		Ref      refJSON      `json:"ref"`
		Streams  []streamJSON `json:"streams"`
		Warnings []string     `json:"warnings"`
	}{
		d.At, d.WindowNs, d.Grid, d.Periods, d.Basis.String(),
		refJSON{d.Ref.Stream, d.Ref.Channel},
		streams, nonNil(d.Warnings),
	})
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	e, res, open, _, release := s.filesEntry(w, r)
	if e == nil {
		return
	}
	defer release()
	p := &params{v: r.URL.Query()}
	q := analysis.CompareQuery{
		A: p.int("a", 0, true), B: p.int("b", 0, true), Px: p.int("px", 0, false), Raw: p.raw(), Open: open,
	}
	q.From, q.To = p.interval()
	if p.err != nil {
		writeError(w, http.StatusBadRequest, p.err.Error())
		return
	}
	c, err := res.Compare(r.Context(), q)
	if err != nil {
		writeAnalysisError(w, err)
		return
	}
	type statsJSON struct {
		N    int `json:"n"`
		Mean num `json:"mean"`
		Std  num `json:"std"`
		Min  num `json:"min"`
		Max  num `json:"max"`
	}
	type diffJSON struct {
		MaxAbs num `json:"max_abs"`
		RMS    num `json:"rms"`
		RMSA   num `json:"rms_a"`
	}
	diff := make([]diffJSON, len(c.Diff))
	for i, d := range c.Diff {
		diff[i] = diffJSON{num(d.MaxAbs), num(d.RMS), num(d.RMSA)}
	}
	dl := c.DelayUs
	writeJSON(w, http.StatusOK, struct {
		A         int           `json:"a"`
		B         int           `json:"b"`
		DataA     int           `json:"data_a"`
		DataB     int           `json:"data_b"`
		From      int64         `json:"from"`
		To        int64         `json:"to"`
		Rate      int           `json:"rate"`
		Scaled    bool          `json:"scaled"`
		ScaleNote string        `json:"scale_note,omitempty"`
		Channels  []channelJSON `json:"channels"`
		Pairs     int           `json:"pairs"`
		OnlyA     int           `json:"only_a"`
		OnlyB     int           `json:"only_b"`
		Unpaired  num           `json:"unpaired"`
		DelayUs   statsJSON     `json:"delay_us"`
		Diff      []diffJSON    `json:"diff"`
		BucketNs  int64         `json:"bucket_ns"`
		X         []int64       `json:"x"`
		Min       []nums        `json:"min"`
		Max       []nums        `json:"max"`
		Warnings  []string      `json:"warnings"`
	}{
		c.A, c.B, c.DataA, c.DataB, c.From, c.To, c.Rate, c.Scaled, scaleNoteOf(c.Scaled),
		channelsJSON(c.Channels), c.Pairs, c.OnlyA, c.OnlyB, num(c.Unpaired),
		statsJSON{dl.N, num(dl.Mean), num(dl.Std), num(dl.Min), num(dl.Max)},
		diff,
		c.BucketNs, nonNil(c.X), numsOf(c.Min), numsOf(c.Max), nonNil(c.Warnings),
	})
}

// handlePcap — фрагмент дампа в классическом pcap [06, «Фрагмент pcap»].
func (s *Server) handlePcap(w http.ResponseWriter, r *http.Request) {
	e, res, open, formats, release := s.filesEntry(w, r)
	if e == nil {
		return
	}
	defer release()
	p := &params{v: r.URL.Query()}
	q := &analysis.FragmentQuery{Stream: p.int("stream", -1, false), Open: open, FCS: capture.FCSUnknown}
	q.From, q.To = p.interval()
	if p.err != nil {
		writeError(w, http.StatusBadRequest, p.err.Error())
		return
	}
	for i := range formats {
		q.Nano = q.Nano || formats[i].Nanosecond()
		switch fcs := formats[i].FCSLen(); {
		case i == 0:
			q.FCS = fcs
		case fcs != q.FCS:
			q.FCS = capture.FCSUnknown
		}
	}
	if err := res.CheckFragment(q); err != nil {
		writeAnalysisError(w, err)
		return
	}
	_, files := e.fileNames()
	svID := ""
	if q.Stream >= 0 {
		svID = res.Streams[q.Stream].Key.SvID
	}
	h := w.Header()
	h.Set("Content-Type", "application/vnd.tcpdump.pcap")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment",
		map[string]string{"filename": fragmentName(files, q.From, q.To, svID, s.cfg.Location)}))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	n, err := res.Fragment(r.Context(), q, w)
	if err != nil {
		// Заголовки уже отправлены: клиент получит обрезанный файл.
		s.log.Warn("фрагмент pcap прерван", "id", e.id, "frames", n, "err", err)
		return
	}
	s.log.Info("фрагмент pcap", "id", e.id, "frames", n, "stream", q.Stream)
}

// fragmentName — имя файла фрагмента: «<первый файл без расширения>_
// <начало ЧЧММСС.ммм в поясе анализа>_<длительность>ms[_<svID>].pcap».
func fragmentName(files []string, from, to int64, svID string, loc *time.Location) string {
	base := "dump"
	if len(files) > 0 {
		base = strings.TrimSuffix(files[0], filepath.Ext(files[0]))
	}
	name := fmt.Sprintf("%s_%s_%dms", base, time.Unix(0, from).In(loc).Format("150405.000"),
		(to-from+999_999)/1_000_000)
	if svID != "" {
		name += "_" + svID
	}
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		case r > 127:
			return r // кириллица в имени файла допустима (RFC 2231 в FormatMediaType)
		}
		return '_'
	}, name)
	return clean + ".pcap"
}
