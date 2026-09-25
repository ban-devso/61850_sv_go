package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

// Загрузка дампа через браузер [06, POST /api/analyses].
//
// Анализ идёт прямо из потока multipart: ответ 201 {id} отправляется после
// заголовков первой части (полнодуплексный режим HTTP/1.1), а тело читается
// дальше тем же обработчиком. Один файл на диск не пишется. Слияние
// нескольких файлов одного захвата (eth0 и eth1) требует читать их
// одновременно, а части multipart идут друг за другом, поэтому при
// count = N > 1 первые N − 1 частей копируются во временные файлы
// (Config.TempDir), которые удаляются сразу после анализа, а последняя
// читается из потока. Число файлов передаётся параметром count до начала
// тела: иначе после первой части нельзя узнать, будет ли вторая.

// formFiles — имя поля файлов в multipart.
const formFiles = "files"

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	count := 1
	if v := r.URL.Query().Get("count"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxFiles {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("count: ожидается число файлов от 1 до %d", maxFiles))
			return
		}
		count = n
	}
	body := &countingReader{r: r.Body}
	r.Body = readCloser{Reader: body, Closer: r.Body}
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "ожидается multipart/form-data с полем files: "+err.Error())
		return
	}
	part, err := nextFile(mr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "нет файла в поле files: "+err.Error())
		return
	}
	e := s.newEntry(sourceUpload, []string{partName(part)})
	e.total.Store(max(r.ContentLength, 0))
	s.log.Info("загрузка дампа", "id", e.id, "file", partName(part), "count", count)

	rc := http.NewResponseController(w)
	// Без полного дуплекса (HTTP/1.1) тело после ответа может стать
	// недоступным; ошибка — только у ResponseWriter без поддержки (тесты).
	if err := rc.EnableFullDuplex(); err != nil {
		s.log.Debug("полный дуплекс недоступен", "id", e.id, "err", err)
	}
	// Ответ без Content-Length: законченный ответ клиенты (Go, браузеры)
	// считают сигналом прекратить отправку тела. Первая строка тела —
	// {"id": …}; тело закрывается по окончании анализа загрузки.
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	if _, err := w.Write([]byte(`{"id":"` + e.id + "\"}\n")); err != nil {
		s.log.Debug("ответ 201", "id", e.id, "err", err)
	}
	if err := rc.Flush(); err != nil {
		s.log.Debug("отправка ответа 201", "id", e.id, "err", err)
	}

	// Отмена прерывает и чтение тела, заблокированное на медленном клиенте.
	deadline := func(t time.Time) {
		if err := rc.SetReadDeadline(t); err != nil {
			s.log.Debug("срок чтения тела", "id", e.id, "err", err)
		}
	}
	stop := context.AfterFunc(e.ctx, func() { deadline(time.Now()) }) //nolint:contextcheck // анализ живёт по своему контексту (cancel, DELETE), а не по контексту запроса
	res, rep, err := s.runUpload(e, mr, part, count, body)
	if !stop() {
		// Срок чтения уже сдвинут: соединение keep-alive иначе не примет
		// следующий запрос.
		deadline(time.Time{})
	}
	s.logFinish(e, err)
	e.finish(res, rep, err)
}

// readCloser — тело запроса со счётчиком байт.
type readCloser struct {
	io.Reader
	io.Closer
}

// nextFile возвращает следующую часть с файлом в поле files, пропуская
// прочие поля.
func nextFile(mr *multipart.Reader) (*multipart.Part, error) {
	for {
		p, err := mr.NextPart()
		if err != nil {
			return nil, err
		}
		if p.FormName() == formFiles && p.FileName() != "" {
			return p, nil
		}
		if _, err := io.Copy(io.Discard, p); err != nil {
			return nil, err
		}
	}
}

// partName — имя файла части без каталога.
func partName(p *multipart.Part) string { return filepath.Base(p.FileName()) }

// runUpload анализирует части загрузки: count − 1 во временные файлы,
// последнюю — из потока.
func (s *Server) runUpload(e *entry, mr *multipart.Reader, part *multipart.Part, count int,
	body *countingReader,
) (*analysis.Result, *report.Report, error) {
	var (
		temps []string
		files []*capture.File
	)
	defer func() {
		if err := closeFiles(files); err != nil {
			s.log.Warn("закрытие временных файлов", "id", e.id, "err", err)
		}
		for _, p := range temps {
			if err := os.Remove(p); err != nil { //nolint:gosec // путь создан os.CreateTemp
				s.log.Warn("удаление временного файла", "path", p, "err", err)
			}
		}
	}()
	if !s.acquire(e) {
		return nil, nil, e.ctx.Err()
	}
	defer s.release()
	e.setStage(stageReading)

	names := []string{partName(part)}
	srcs := make([]capture.Source, 0, count)
	for len(srcs) < count-1 {
		path, err := s.spool(e.ctx, part)
		if path != "" {
			temps = append(temps, path)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("файл %s: %w", names[len(srcs)], err)
		}
		f, err := capture.Open(path)
		if err != nil {
			return nil, nil, fmt.Errorf("файл %s: %w", names[len(srcs)], errors.Unwrap(err))
		}
		files = append(files, f)
		srcs = append(srcs, f)
		if part, err = nextFile(mr); err != nil {
			return nil, nil, fmt.Errorf("ожидалось файлов: %d, получено: %d", count, len(srcs))
		}
		names = append(names, partName(part))
		e.setFiles(names)
	}
	last, err := capture.NewReader(part)
	if err != nil {
		return nil, nil, fmt.Errorf("файл %s: %w", names[len(names)-1], err)
	}
	srcs = append(srcs, last)

	j := &job{
		infos:  make([]analysis.FileInfo, len(names)),
		inputs: make([]report.Input, len(names)),
		bytes:  body.n.Load,
		opts:   analysis.Options{Series: true},
	}
	for i, n := range names {
		j.infos[i] = analysis.FileInfo{Name: n}
		j.inputs[i] = report.Input{Path: n}
	}
	j.src = srcs[0]
	if len(srcs) > 1 {
		j.src = capture.NewMerger(srcs...)
	}
	j.sizes = func() {
		for i, f := range files {
			j.inputs[i].Size = f.Size()
		}
		j.inputs[len(names)-1].Size = last.Stats().BytesRead
	}
	res, rep, err := s.analyze(e, j)
	if err != nil {
		return nil, nil, err
	}
	if _, err := nextFile(mr); err == nil {
		return nil, nil, fmt.Errorf("файлов больше, чем count = %d", count)
	}
	return res, rep, nil
}

// spool копирует часть во временный файл и возвращает его путь.
func (s *Server) spool(ctx context.Context, part io.Reader) (string, error) {
	f, err := os.CreateTemp(s.cfg.TempDir, "svanalyzer-upload-*.pcap")
	if err != nil {
		return "", fmt.Errorf("временный файл: %w", err)
	}
	_, err = io.Copy(f, ctxReader{ctx: ctx, r: part})
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("временный файл: %w", cerr)
	}
	return f.Name(), err
}

// ctxReader прекращает чтение после отмены ctx.
type ctxReader struct {
	ctx context.Context //nolint:containedctx // обёртка io.Reader на время копирования
	r   io.Reader
}

func (c ctxReader) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}
