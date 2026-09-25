package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

// maxFiles — предел файлов одного анализа.
const maxFiles = 16

// maxLocalBody — предел тела POST /api/analyses/local.
const maxLocalBody = 1 << 20

// writeJSON пишет ответ JSON с кодом code.
func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ошибка сериализации ответа: "+err.Error())
		return
	}
	writeRaw(w, code, b)
}

// writeRaw пишет готовое тело JSON.
func writeRaw(w http.ResponseWriter, code int, b []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(code)
	if _, err := w.Write(b); err != nil { //nolint:gosec // тело — JSON с Content-Type application/json, не HTML
		return // клиент закрыл соединение
	}
}

// errorJSON — тело ошибки [06].
type errorJSON struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, code int, msg string) {
	b, err := json.Marshal(errorJSON{Error: msg})
	if err != nil {
		b = []byte(`{"error":"ошибка"}`)
	}
	writeRaw(w, code, b)
}

// progressJSON — прогресс анализа [06].
type progressJSON struct {
	Bytes      int64  `json:"bytes"`
	TotalBytes int64  `json:"total_bytes"`
	Frames     int64  `json:"frames"`
	Stage      string `json:"stage"`
	ElapsedNs  int64  `json:"elapsed_ns"`
}

func (e *entry) progress() progressJSON {
	end := e.finished.Load()
	if end == 0 {
		end = time.Now().UnixNano()
	}
	return progressJSON{
		Bytes:      e.bytes.Load(),
		TotalBytes: e.total.Load(),
		Frames:     e.frames.Load(),
		Stage:      *e.stage.Load(),
		ElapsedNs:  end - e.created.UnixNano(),
	}
}

// listItemJSON — элемент GET /api/analyses.
type listItemJSON struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Files     []string     `json:"files"`
	Source    string       `json:"source"`
	State     string       `json:"state"`
	Created   string       `json:"created"`
	CreatedTS int64        `json:"created_ts"`
	Progress  progressJSON `json:"progress"`
}

// summaryJSON — GET /api/analyses/{id} и событие done SSE.
type summaryJSON struct {
	listItemJSON
	Error  string          `json:"error,omitempty"`
	Detail bool            `json:"detail"`
	Report *report.Summary `json:"report,omitempty"`
}

func (s *Server) listItem(e *entry) listItemJSON {
	state, _, _ := e.snapshot()
	name, files := e.fileNames()
	return listItemJSON{
		ID: e.id, Name: name, Files: files, Source: e.source, State: state,
		Created:   e.created.In(s.cfg.Location).Format(time.RFC3339Nano),
		CreatedTS: e.created.UnixNano(),
		Progress:  e.progress(),
	}
}

func (s *Server) summary(e *entry) summaryJSON {
	state, msg, rep := e.snapshot()
	out := summaryJSON{listItemJSON: s.listItem(e), Error: msg, Detail: e.source == sourceLocal || e.hasFiles()}
	out.State = state
	if state == stateDone {
		sum := rep.Summary()
		out.Report = &sum
	}
	return out
}

// versionJSON — ответ GET /api/version.
type versionJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// handleVersion отдаёт имя и версию инструмента для интерфейса.
func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, versionJSON{Name: report.ToolName, Version: s.cfg.Version})
}

func (s *Server) handleList(w http.ResponseWriter, _ *http.Request) {
	items := s.reg.list()
	out := make([]listItemJSON, len(items))
	for i, e := range items {
		out[i] = s.listItem(e)
	}
	writeJSON(w, http.StatusOK, out)
}

// entryOf находит анализ по {id}; при ошибке пишет 404.
func (s *Server) entryOf(w http.ResponseWriter, r *http.Request) *entry {
	e := s.reg.get(r.PathValue("id"))
	if e == nil {
		writeError(w, http.StatusNotFound, "нет анализа "+r.PathValue("id"))
	}
	return e
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	if e := s.entryOf(w, r); e != nil {
		writeJSON(w, http.StatusOK, s.summary(e))
	}
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	if e := s.entryOf(w, r); e != nil {
		e.cancel()
		writeJSON(w, http.StatusAccepted, s.listItem(e))
	}
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	e := s.reg.remove(r.PathValue("id"))
	if e == nil {
		writeError(w, http.StatusNotFound, "нет анализа "+r.PathValue("id"))
		return
	}
	e.cancel()
	// Копия удаляется после завершения анализа: до этого её пишет
	// загрузка (и сама удалит при отмене).
	go func() {
		<-e.done
		s.dropTemp(e)
	}()
	w.WriteHeader(http.StatusNoContent)
}

// createdJSON — ответ 201 на создание анализа.
type createdJSON struct {
	ID string `json:"id"`
}

// localRequest — тело POST /api/analyses/local.
type localRequest struct {
	Paths []string `json:"paths"`
}

// handleLocal запускает анализ файлов с диска: пути абсолютные, файлы —
// существующие обычные файлы дампов.
func (s *Server) handleLocal(w http.ResponseWriter, r *http.Request) {
	var req localRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLocalBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "тело запроса: ожидается {\"paths\": [...]}: "+err.Error())
		return
	}
	if len(req.Paths) == 0 || len(req.Paths) > maxFiles {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("нужно от 1 до %d путей", maxFiles))
		return
	}
	files, err := openLocal(req.Paths)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	names := make([]string, len(files))
	j := &job{
		infos:  make([]analysis.FileInfo, len(files)),
		inputs: make([]report.Input, len(files)),
		opts:   analysis.Options{Series: true, SeekIndex: true},
	}
	srcs := make([]capture.Source, len(files))
	var total int64
	for i, f := range files {
		names[i] = filepath.Base(req.Paths[i])
		j.infos[i] = analysis.FileInfo{Name: names[i]}
		j.inputs[i] = report.Input{Path: req.Paths[i], Size: f.Size()}
		srcs[i] = f
		total += f.Size()
	}
	j.src = srcs[0]
	if len(srcs) > 1 {
		j.src = capture.NewMerger(srcs...)
	}
	e := s.newEntry(sourceLocal, names)
	e.paths = req.Paths
	e.total.Store(total)
	s.log.Info("анализ файлов с диска", "id", e.id, "files", names)
	go s.runLocal(e, j, files)
	writeJSON(w, http.StatusCreated, createdJSON{ID: e.id})
}

// openLocal проверяет пути и открывает файлы.
func openLocal(paths []string) (files []*capture.File, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, closeFiles(files))
			files = nil
		}
	}()
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return files, fmt.Errorf("путь %q не абсолютный", p)
		}
		st, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return files, fmt.Errorf("файл %q не найден", p)
		}
		if err != nil {
			return files, fmt.Errorf("файл %q: %w", p, err)
		}
		if !st.Mode().IsRegular() {
			return files, fmt.Errorf("%q — не обычный файл", p)
		}
		f, err := capture.Open(p)
		if err != nil {
			return files, fmt.Errorf("файл %q: %w", p, err)
		}
		files = append(files, f)
	}
	return files, nil
}

// runLocal выполняет анализ файлов с диска и закрывает их.
func (s *Server) runLocal(e *entry, j *job, files []*capture.File) {
	defer func() {
		if err := closeFiles(files); err != nil {
			s.log.Warn("закрытие файлов", "id", e.id, "err", err)
		}
	}()
	if !s.acquire(e) {
		e.finish(nil, nil, e.ctx.Err())
		return
	}
	defer s.release()
	res, rep, err := s.analyze(e, j)
	if err == nil {
		formats := make([]capture.Format, len(files))
		for i, f := range files {
			formats[i] = f.Format()
		}
		e.setCopy("", e.paths, formats)
	}
	s.logFinish(e, err)
	e.finish(res, rep, err)
}

// logFinish пишет итог анализа в журнал.
func (s *Server) logFinish(e *entry, err error) {
	switch {
	case err == nil:
		s.log.Info("анализ завершён", "id", e.id, "frames", e.frames.Load(),
			"elapsed", time.Since(e.created).Round(time.Millisecond))
	case e.ctx.Err() != nil:
		s.log.Info("анализ прерван", "id", e.id)
	default:
		s.log.Warn("анализ не удался", "id", e.id, "err", err)
	}
}

// closeFiles закрывает файлы дампов.
func closeFiles(files []*capture.File) error {
	var err error
	for _, f := range files {
		err = errors.Join(err, f.Close())
	}
	return err
}
