package web

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// Временная копия загрузки [PLAN, этап 6], [06, «Временная копия»].
//
// При загрузке через браузер тело каждой части пишется в файл каталога
// <TempDir>/svanalyzer-<pid>-<случайное> параллельно с анализом (tee).
// После успешного анализа файлы анализа — эти копии: детальный ряд,
// осциллограмма и фрагмент pcap работают так же, как для файлов с диска.
// Каталог удаляется при DELETE анализа, остановке сервера (Close), а также
// при ошибке, отмене и панике обработчика загрузки. Если процесс
// завершился аварийно, каталоги с pid умершего процесса удаляет следующий
// запуск serve (sweepTemps). serve --no-temp-copy отключает копию.

// tempPrefix — префикс каталогов временных копий.
const tempPrefix = "svanalyzer-"

// tempParent — каталог для временных копий.
func (s *Server) tempParent() string {
	if s.cfg.TempDir != "" {
		return s.cfg.TempDir
	}
	return os.TempDir()
}

// newTempDir создаёт каталог временной копии анализа.
func (s *Server) newTempDir() (string, error) {
	dir, err := os.MkdirTemp(s.tempParent(), tempPrefix+strconv.Itoa(os.Getpid())+"-")
	if err != nil {
		return "", fmt.Errorf("каталог временной копии: %w", err)
	}
	return dir, nil
}

// teeFile — файл временной копии: ошибка записи (нет места на диске)
// не прерывает анализ, а отменяет копию.
type teeFile struct {
	f      *os.File
	failed error
}

func (t *teeFile) Write(b []byte) (int, error) {
	if t.failed == nil {
		if _, err := t.f.Write(b); err != nil {
			t.failed = err
		}
	}
	return len(b), nil
}

// close закрывает файл и возвращает первую ошибку записи.
func (t *teeFile) close() error {
	return errors.Join(t.failed, t.f.Close())
}

// createTee создаёт файл копии name в каталоге dir.
func createTee(dir, name string, i int) (*teeFile, error) {
	// Имя части — от клиента: только базовое имя с номером, без каталогов.
	base := strconv.Itoa(i) + "_" + filepath.Base(filepath.Clean("/"+name))
	f, err := os.Create(filepath.Join(dir, base)) //nolint:gosec // каталог создан MkdirTemp, имя без каталогов
	if err != nil {
		return nil, fmt.Errorf("файл временной копии: %w", err)
	}
	return &teeFile{f: f}, nil
}

// setCopy делает файлы копии файлами анализа (после успешного анализа).
func (e *entry) setCopy(dir string, paths []string, formats []capture.Format) {
	e.filesMu.Lock()
	defer e.filesMu.Unlock()
	e.tempDir, e.paths, e.formats = dir, paths, formats
}

// useFiles возвращает FileOpener по файлам анализа и функцию освобождения;
// ok = false — файлов нет (загрузка без копии или копия удалена). Пока не
// вызвана release, файлы не удаляются.
func (e *entry) useFiles() (open analysis.FileOpener, formats []capture.Format, release func(), ok bool) {
	e.filesMu.RLock()
	if e.paths == nil || e.formats == nil {
		e.filesMu.RUnlock()
		return nil, nil, func() {}, false
	}
	paths, fms := e.paths, e.formats
	open = func(file int, pos capture.Position) (*capture.File, error) {
		return capture.OpenAt(paths[file], fms[file], pos)
	}
	return open, fms, e.filesMu.RUnlock, true
}

// hasFiles сообщает, есть ли файлы для перечитывания.
func (e *entry) hasFiles() bool {
	e.filesMu.RLock()
	defer e.filesMu.RUnlock()
	return e.paths != nil && e.formats != nil
}

// dropFiles удаляет временную копию анализа (файлы с диска не трогает).
func (e *entry) dropFiles() error {
	e.filesMu.Lock()
	defer e.filesMu.Unlock()
	if e.tempDir == "" {
		return nil
	}
	err := os.RemoveAll(e.tempDir)
	e.tempDir, e.paths, e.formats = "", nil, nil
	return err
}

// trackTemp запоминает анализ с временной копией (для Close).
func (s *Server) trackTemp(e *entry) {
	s.tempMu.Lock()
	defer s.tempMu.Unlock()
	s.temps[e] = struct{}{}
}

// dropTemp удаляет временную копию анализа e.
func (s *Server) dropTemp(e *entry) {
	s.tempMu.Lock()
	delete(s.temps, e)
	s.tempMu.Unlock()
	if err := e.dropFiles(); err != nil {
		s.log.Warn("удаление временной копии", "id", e.id, "err", err)
	}
}

// dropTemps удаляет все временные копии (остановка сервера).
func (s *Server) dropTemps() {
	s.tempMu.Lock()
	all := make([]*entry, 0, len(s.temps))
	for e := range s.temps {
		all = append(all, e)
	}
	s.tempMu.Unlock()
	for _, e := range all {
		s.dropTemp(e)
	}
}

// sweepTemps удаляет каталоги временных копий процессов, которых уже нет
// (аварийное завершение прошлого запуска): имя svanalyzer-<pid>-….
func (s *Server) sweepTemps() {
	parent := s.tempParent()
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, de := range ents {
		name := de.Name()
		rest, ok := strings.CutPrefix(name, tempPrefix)
		if !de.IsDir() || !ok {
			continue
		}
		pidStr, _, ok := strings.Cut(rest, "-")
		pid, err := strconv.Atoi(pidStr)
		if !ok || err != nil || pid == os.Getpid() || processAlive(pid) {
			continue
		}
		path := filepath.Join(parent, name)
		if err := os.RemoveAll(path); err != nil {
			s.log.Warn("удаление старой временной копии", "path", path, "err", err)
			continue
		}
		s.log.Info("удалена временная копия завершившегося процесса", "path", path)
	}
}

// processAlive сообщает, жив ли процесс pid.
func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		// FindProcess на Windows открывает процесс: успех — процесс есть.
		return p.Release() == nil
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}
