package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

// Состояния анализа [06].
const (
	stateRunning  = "running"
	stateDone     = "done"
	stateFailed   = "failed"
	stateCanceled = "canceled"
)

// Стадии прогресса [06]; queued — ждёт свободного слота (одновременно
// не больше Config.MaxRunning анализов).
const (
	stageQueued    = "queued"
	stageReading   = "reading"
	stageFinishing = "finishing"
	stageDone      = "done"
)

// Источники анализа.
const (
	sourceUpload = "upload"
	sourceLocal  = "local"
)

// errCanceled — текст ошибки отменённого анализа [06].
const errCanceled = "прервано"

// entry — анализ в истории процесса.
type entry struct {
	id      string
	source  string
	created time.Time

	// paths и formats — файлы анализа для перечитывания участков
	// (детальный ряд, осциллограмма, фрагмент pcap): файлы с диска (local)
	// или временная копия загрузки (tempDir, tempcopy.go); nil — нет.
	// Защищены filesMu: запросы держат RLock, удаление копии — Lock.
	filesMu sync.RWMutex
	paths   []string
	formats []capture.Format
	tempDir string

	ctx    context.Context //nolint:containedctx // контекст анализа живёт вместе с ним
	cancel context.CancelFunc
	done   chan struct{} // закрывается по завершении

	// Прогресс: обновляется анализом, читается API без блокировок.
	bytes, total, frames atomic.Int64
	stage                atomic.Pointer[string]
	finished             atomic.Int64 // нс Unix конца анализа, 0 — идёт

	mu     sync.Mutex
	name   string
	files  []string // имена файлов
	state  string
	errMsg string
	res    *analysis.Result
	rep    *report.Report
	issues *issueIndex
}

// newID — случайный идентификатор анализа (16 шестнадцатеричных цифр).
func newID() string {
	var b [8]byte
	rand.Read(b[:]) // crypto/rand.Read не возвращает ошибку
	return hex.EncodeToString(b[:])
}

// newEntry создаёт анализ в состоянии running (стадия queued).
func (s *Server) newEntry(source string, files []string) *entry {
	ctx, cancel := context.WithCancel(s.ctx)
	e := &entry{
		id:      newID(),
		name:    analysisName(files),
		files:   files,
		source:  source,
		created: time.Now(),
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		state:   stateRunning,
	}
	e.setStage(stageQueued)
	s.reg.add(e)
	return e
}

// analysisName — имя анализа по файлам: «eth0.pcap, eth1.pcap».
func analysisName(files []string) string {
	name := ""
	for i, f := range files {
		if i > 0 {
			name += ", "
		}
		name += f
	}
	return name
}

func (e *entry) setStage(st string) { e.stage.Store(&st) }

// setFiles обновляет имена файлов (загрузка: по мере прихода частей).
func (e *entry) setFiles(names []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.files = slices.Clone(names)
	e.name = analysisName(e.files)
}

// fileNames — имя анализа и имена файлов.
func (e *entry) fileNames() (string, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.name, e.files
}

// snapshot — состояние, ошибка и результат под блокировкой.
func (e *entry) snapshot() (state, errMsg string, rep *report.Report) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state, e.errMsg, e.rep
}

// result — результат завершённого анализа; ok = false — анализ не done.
func (e *entry) result() (res *analysis.Result, rep *report.Report, ix *issueIndex, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.res, e.rep, e.issues, e.state == stateDone
}

// finish фиксирует итог анализа и закрывает done.
func (e *entry) finish(res *analysis.Result, rep *report.Report, err error) {
	e.mu.Lock()
	switch {
	case err == nil:
		e.state = stateDone
		e.res, e.rep = res, rep
		e.issues = newIssueIndex(res, rep)
		// Строки поиска q (~125 мс на 200 000 событий) — заранее, чтобы
		// первый запрос с q укладывался в 100 мс.
		go e.issues.texts()
	case e.ctx.Err() != nil:
		e.state, e.errMsg = stateCanceled, errCanceled
	default:
		e.state, e.errMsg = stateFailed, err.Error()
	}
	e.mu.Unlock()
	e.setStage(stageDone)
	e.finished.Store(time.Now().UnixNano())
	e.cancel()
	close(e.done)
}

// registry — история анализов процесса.
type registry struct {
	mu    sync.Mutex
	items []*entry // в порядке создания
}

func newRegistry() *registry { return &registry{} }

func (r *registry) add(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, e)
}

func (r *registry) get(id string) *entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.items {
		if e.id == id {
			return e
		}
	}
	return nil
}

// remove удаляет анализ из истории.
func (r *registry) remove(id string) *entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range r.items {
		if e.id == id {
			r.items = slices.Delete(r.items, i, i+1)
			return e
		}
	}
	return nil
}

// list — анализы, новые первыми.
func (r *registry) list() []*entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.items)
	slices.Reverse(out)
	return out
}

// job — входные данные анализа.
type job struct {
	src    capture.Source
	infos  []analysis.FileInfo
	inputs []report.Input
	// bytes — прочитано байт входа (для прогресса); nil — src.Stats().
	bytes func() int64
	// sizes — заполняет размеры inputs после чтения (загрузка); nil — уже
	// известны.
	sizes func()
	// opts — ряды всегда, индекс смещений — для файлов с диска.
	opts analysis.Options
}

// acquire ждёт слот анализа; false — анализ отменён раньше.
func (s *Server) acquire(e *entry) bool {
	select {
	case s.sem <- struct{}{}:
		return true
	case <-e.ctx.Done():
		return false
	}
}

func (s *Server) release() { <-s.sem }

// analyze прогоняет анализ j и строит отчёт; вызывающий уже занял слот.
func (s *Server) analyze(e *entry, j *job) (*analysis.Result, *report.Report, error) {
	e.setStage(stageReading)
	start := time.Now()
	ps := &progressSource{src: j.src, e: e, bytes: j.bytes}
	if ps.bytes == nil {
		ps.bytes = func() int64 { return j.src.Stats().BytesRead }
	}
	res, err := analysis.RunWith(e.ctx, s.cfg.Analysis, j.opts, j.infos, ps)
	if err != nil {
		return nil, nil, err
	}
	ps.flush()
	if j.sizes != nil {
		j.sizes()
	}
	rep := report.Build(res, report.Options{
		Location: s.cfg.Location, Vendor: s.cfg.Vendor, Version: s.cfg.Version,
		AnalyzedAt: start, Duration: time.Since(start), Inputs: j.inputs,
	})
	return res, rep, nil
}

// progressSource передаёт кадры источника анализу и обновляет прогресс
// каждые progressEvery кадров.
type progressSource struct {
	src   capture.Source
	e     *entry
	bytes func() int64
	n     int64
}

const progressEvery = 1024

func (p *progressSource) Next(f *capture.Frame) error {
	err := p.src.Next(f)
	if err == nil {
		p.n++
		if p.n%progressEvery == 0 {
			p.flush()
		}
		return nil
	}
	p.flush()
	if errors.Is(err, io.EOF) {
		p.e.setStage(stageFinishing)
	}
	return err
}

func (p *progressSource) Stats() capture.Stats { return p.src.Stats() }

// flush публикует прогресс.
func (p *progressSource) flush() {
	p.e.frames.Store(p.n)
	p.e.bytes.Store(p.bytes())
}

// countingReader считает прочитанные байты атомарно (тело загрузки).
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}
