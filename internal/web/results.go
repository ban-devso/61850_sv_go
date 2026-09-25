package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

// doneEntry находит завершённый анализ; иначе пишет 404 или 409.
func (s *Server) doneEntry(w http.ResponseWriter, r *http.Request) (*entry, *analysis.Result, *report.Report, *issueIndex) {
	e := s.entryOf(w, r)
	if e == nil {
		return nil, nil, nil, nil
	}
	res, rep, ix, ok := e.result()
	if !ok {
		writeError(w, http.StatusConflict, "анализ не завершён")
		return nil, nil, nil, nil
	}
	return e, res, rep, ix
}

func (s *Server) handleStreams(w http.ResponseWriter, r *http.Request) {
	_, _, rep, _ := s.doneEntry(w, r)
	if rep == nil {
		return
	}
	streams := make([]any, len(rep.Streams))
	for i := range streams {
		streams[i] = rep.StreamJSON(i)
	}
	writeJSON(w, http.StatusOK, struct {
		TimeZone any   `json:"timezone"`
		Streams  []any `json:"streams"`
	}{rep.ZoneJSON(), streams})
}

// handleSeries — ряд потока для графика [06, «Ряды»].
func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	e, res, _, _ := s.doneEntry(w, r)
	if e == nil {
		return
	}
	q, err := parseSeriesQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if e.source == sourceLocal {
		q.Open = func(file int, pos capture.Position) (*capture.File, error) {
			return capture.OpenAt(e.paths[file], e.formats[file], pos)
		}
	}
	d, err := res.Series(r.Context(), q)
	switch {
	case errors.Is(err, analysis.ErrBadStream), errors.Is(err, analysis.ErrBadRange):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeRaw(w, http.StatusOK, appendSeries(nil, d))
}

// parseSeriesQuery разбирает stream, metric, from, to, px.
func parseSeriesQuery(r *http.Request) (analysis.SeriesQuery, error) {
	v := r.URL.Query()
	var q analysis.SeriesQuery
	st := v.Get("stream")
	if st == "" {
		return q, errors.New("stream: обязательный параметр")
	}
	var err error
	if q.Stream, err = strconv.Atoi(st); err != nil {
		return q, fmt.Errorf("stream: ожидается индекс потока, получено %q", st)
	}
	metric := v.Get("metric")
	if metric == "" {
		return q, errors.New("metric: обязательный параметр (dt, dev, phase, state)")
	}
	if q.Metric, err = analysis.ParseMetric(metric); err != nil {
		return q, err
	}
	for _, p := range []struct {
		name string
		dst  *int64
	}{{"from", &q.From}, {"to", &q.To}} {
		if s := v.Get(p.name); s != "" {
			if *p.dst, err = strconv.ParseInt(s, 10, 64); err != nil {
				return q, fmt.Errorf("%s: ожидается метка в нс, получено %q", p.name, s)
			}
		}
	}
	if s := v.Get("px"); s != "" {
		if q.Px, err = strconv.Atoi(s); err != nil || q.Px <= 0 {
			return q, fmt.Errorf("px: ожидается положительное число, получено %q", s)
		}
	}
	return q, nil
}

// appendSeries пишет ряд в JSON [06]: пустые значения — null.
func appendSeries(b []byte, d *analysis.SeriesData) []byte {
	b = append(b, `{"stream":`...)
	b = strconv.AppendInt(b, int64(d.Stream), 10)
	b = append(b, `,"metric":"`...)
	b = append(b, d.Metric.String()...)
	b = append(b, `","level_ns":`...)
	b = strconv.AppendInt(b, d.LevelNs, 10)
	b = append(b, `,"from":`...)
	b = strconv.AppendInt(b, d.From, 10)
	b = append(b, `,"to":`...)
	b = strconv.AppendInt(b, d.To, 10)
	b = append(b, `,"x":[`...)
	for i, x := range d.X {
		if i > 0 {
			b = append(b, ',')
		}
		b = strconv.AppendInt(b, x, 10)
	}
	b = append(b, ']')
	if d.Metric == analysis.MetricState {
		b = appendInt8s(b, "sync", d.Sync)
		b = appendInt8s(b, "lan_a", d.LanA)
		b = appendInt8s(b, "lan_b", d.LanB)
		b = appendInt8s(b, "quality", d.Quality)
	} else {
		b = appendValues(b, "min", d.Min, d.Valid)
		b = appendValues(b, "max", d.Max, d.Valid)
	}
	if d.LevelNs == 0 {
		b = append(b, `,"frame":[`...)
		for i, f := range d.Frame {
			if i > 0 {
				b = append(b, ',')
			}
			b = strconv.AppendUint(b, f, 10)
		}
		b = append(b, ']')
	}
	return append(b, '}')
}

func appendValues(b []byte, name string, v []float64, ok []bool) []byte {
	b = append(b, `,"`...)
	b = append(b, name...)
	b = append(b, `":[`...)
	for i := range v {
		if i > 0 {
			b = append(b, ',')
		}
		if !ok[i] {
			b = append(b, "null"...)
			continue
		}
		b = strconv.AppendFloat(b, v[i], 'f', -1, 64)
	}
	return append(b, ']')
}

// appendInt8s пишет значения; отрицательное — null.
func appendInt8s[T int8 | int16](b []byte, name string, v []T) []byte {
	b = append(b, `,"`...)
	b = append(b, name...)
	b = append(b, `":[`...)
	for i, x := range v {
		if i > 0 {
			b = append(b, ',')
		}
		if x < 0 {
			b = append(b, "null"...)
			continue
		}
		b = strconv.AppendInt(b, int64(x), 10)
	}
	return append(b, ']')
}

// reportBase — имя отчёта по первому файлу, как у analyze --xlsx:
// «61850_9_2_pcap_<имя без расширения>».
func reportBase(files []string) string {
	name := "dump"
	if len(files) > 0 {
		name = strings.TrimSuffix(files[0], filepath.Ext(files[0]))
	}
	return "61850_9_2_pcap_" + name
}

// Типы выгрузок.
var exportKinds = map[string]struct {
	ctype string
	write func(*report.Report, io.Writer) error
}{
	"xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", (*report.Report).WriteXLSX},
	"json": {"application/json; charset=utf-8", (*report.Report).WriteJSON},
	"csv":  {"text/csv; charset=utf-8", (*report.Report).WriteEventsCSV},
}

// handleExport — выгрузка отчёта: export.xlsx, export.json, export.csv.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	e, _, rep, _ := s.doneEntry(w, r)
	if e == nil {
		return
	}
	ext := strings.TrimPrefix(filepath.Ext(r.URL.Path), ".")
	kind := exportKinds[ext]
	// Отчёт собирается в памяти: при ошибке ответ — 500 с текстом, а не
	// обрезанный файл.
	var buf bytes.Buffer
	if err := kind.write(rep, &buf); err != nil {
		writeError(w, http.StatusInternalServerError, "выгрузка: "+err.Error())
		return
	}
	_, files := e.fileNames()
	h := w.Header()
	h.Set("Content-Type", kind.ctype)
	h.Set("Content-Disposition", mime.FormatMediaType("attachment",
		map[string]string{"filename": reportBase(files) + "." + ext}))
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(buf.Bytes()); err != nil {
		s.log.Debug("выгрузка прервана", "id", e.id, "err", err)
	}
}

// handleSave сохраняет JSON отчёта рядом с первым дампом (только local).
func (s *Server) handleSave(w http.ResponseWriter, r *http.Request) {
	e, _, rep, _ := s.doneEntry(w, r)
	if e == nil {
		return
	}
	if e.source != sourceLocal {
		writeError(w, http.StatusConflict, "сохранение рядом с дампом — только для анализа файлов с диска")
		return
	}
	first := e.paths[0]
	name := filepath.Base(first)
	path := filepath.Join(filepath.Dir(first), reportBase([]string{name})+".json")
	if err := writeFile(path, rep.WriteJSON); err != nil {
		writeError(w, http.StatusInternalServerError, "сохранение: "+err.Error())
		return
	}
	s.log.Info("отчёт сохранён", "id", e.id, "path", path)
	writeJSON(w, http.StatusOK, struct {
		Path string `json:"path"`
	}{path})
}

// writeFile пишет файл через временный в том же каталоге.
func writeFile(path string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".svanalyzer-*.tmp")
	if err != nil {
		return err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		err = errors.Join(err, os.Remove(f.Name()))
	}
	return err
}

// sseEvent пишет событие SSE.
func sseEvent(w io.Writer, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
	return err
}
