//go:build realdumps

package analysis

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// Обвязка реальных дампов (testdata/real — ссылка вне git, testdata/README.md).

const (
	realDir   = "../../testdata/real"
	goldenDir = "../../testdata/golden/real"
)

// runReal анализирует реальные дампы одного захвата (пути относительно
// testdata/real): один файл читается напрямую, несколько — через Merger.
func runReal(t testing.TB, cfg Config, paths ...string) *Result {
	t.Helper()
	e := newRealEngine(t, cfg, paths...)
	src, closeAll := openReal(t, paths...)
	defer closeAll()
	if err := e.run(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	return e.Finish()
}

// newRealEngine создаёт движок с именами файлов paths.
func newRealEngine(t testing.TB, cfg Config, paths ...string) *Engine {
	t.Helper()
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = filepath.Base(p)
	}
	return newTestEngine(cfg, names)
}

// openReal открывает дампы и возвращает источник кадров и закрытие файлов.
func openReal(t testing.TB, paths ...string) (capture.Source, func()) {
	t.Helper()
	files := make([]*capture.File, 0, len(paths))
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	srcs := make([]capture.Source, 0, len(paths))
	for _, p := range paths {
		f, err := capture.Open(filepath.Join(realDir, p))
		if err != nil {
			closeAll()
			t.Fatal(err)
		}
		files = append(files, f)
		srcs = append(srcs, f)
	}
	if len(srcs) == 1 {
		return srcs[0], closeAll
	}
	return capture.NewMerger(srcs...), closeAll
}
