//go:build realdumps

package decode

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// realDir — каталог реальных дампов; переопределяется SVANALYZER_REAL.
func realDir() string {
	if d := os.Getenv("SVANALYZER_REAL"); d != "" {
		return d
	}
	return filepath.Join("..", "..", "testdata", "real")
}

// fileStat — сводка разбора одного дампа.
type fileStat struct {
	frames, sv, short, asdus, withRCT, lsduBad int
	// prp0 — кадры, где эвристика PRP-0 нашла трейлер; prp0Diff — кадры,
	// разбор которых с Options.PRP0 отличается от разбора без неё.
	prp0, prp0Diff int
	problems       [numProblems]int
	invalidASDU    int
	tags           TagSet
	lans           map[uint8]int
	tails          map[int]int // PayloadLen − Length
}

func scanDump(t *testing.T, path string) fileStat {
	t.Helper()
	src, err := capture.Open(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	defer func() { _ = src.Close() }()
	st := fileStat{lans: map[uint8]int{}, tails: map[int]int{}}
	var f, f0 Frame
	err = capture.Each(t.Context(), src, func(cf *capture.Frame) error {
		st.frames++
		err := f.Decode(cf.Data)
		err0 := f0.DecodeWith(cf.Data, Options{PRP0: true})
		if f0.PRP.PRP0 {
			st.prp0++
		}
		if !errors.Is(err0, err) || !framesEqual(&f, &f0) {
			st.prp0Diff++
		}
		switch {
		case errors.Is(err, ErrNotSV):
			return nil
		case errors.Is(err, ErrShort):
			st.short++
			return nil
		}
		st.add(&f)
		return nil
	})
	if err != nil {
		t.Fatalf("%s: чтение: %v", path, err)
	}
	if sk := src.Stats().Skipped; sk != 0 {
		t.Errorf("%s: пропущено кадров не Ethernet: %d", path, sk)
	}
	return st
}

func (st *fileStat) add(f *Frame) {
	st.sv++
	for p := range numProblems {
		if f.Problems.Has(p) {
			st.problems[p]++
		}
	}
	st.tails[f.PayloadLen-int(f.Length)]++
	if f.PRP.Present {
		st.withRCT++
		st.lans[f.PRP.LanID]++
		if !f.PRP.LSDUOK {
			st.lsduBad++
		}
	}
	for i := range f.ASDUs {
		st.asdus++
		st.tags |= f.ASDUs[i].Tags
		if !f.ASDUs[i].Valid {
			st.invalidASDU++
		}
	}
}

func TestDecodeRealDumps(t *testing.T) {
	// testdata/real — символическая ссылка; WalkDir по ней не спускается.
	root, err := filepath.EvalSymlinks(realDir())
	if err != nil {
		t.Skipf("нет реальных дампов: %v", err)
	}
	var files []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".pcap") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Skipf("нет реальных дампов: %v", err)
	}
	if len(files) == 0 {
		t.Skip("нет реальных дампов")
	}
	var totalFrames, totalSV, totalASDU, totalPRP0 int
	for _, path := range files {
		st := scanDump(t, path)
		totalFrames += st.frames
		totalSV += st.sv
		totalASDU += st.asdus
		totalPRP0 += st.prp0
		name := filepath.Base(path)
		t.Logf("%s: кадров %d, SV %d, ASDU %d, RCT %d, LAN %v, хвост %v, теги %s",
			name, st.frames, st.sv, st.asdus, st.withRCT, st.lans, st.tails, st.tags)
		checkDump(t, name, &st)
	}
	t.Logf("итого: файлов %d, кадров %d, SV %d, ASDU %d, PRP-0 %d",
		len(files), totalFrames, totalSV, totalASDU, totalPRP0)
}

func checkDump(t *testing.T, name string, st *fileStat) {
	t.Helper()
	if st.sv == 0 || st.short != 0 {
		t.Errorf("%s: SV %d, коротких %d", name, st.sv, st.short)
	}
	for p, n := range st.problems {
		if n != 0 {
			t.Errorf("%s: %s × %d", name, Problem(p).Code(), n)
		}
	}
	// PRP-0 в дампах нет: эвристика не должна находить трейлер [05, 6.1].
	if st.prp0 != 0 || st.prp0Diff != 0 {
		t.Errorf("%s: ложный PRP-0 в %d кадрах, разбор отличается в %d", name, st.prp0, st.prp0Diff)
	}
	if st.invalidASDU != 0 || st.lsduBad != 0 {
		t.Errorf("%s: невалидных ASDU %d, LSDU не совпал %d", name, st.invalidASDU, st.lsduBad)
	}
	if st.tags.String() != "80 82 83 85 87" {
		t.Errorf("%s: теги %s", name, st.tags)
	}
	wantLAN := map[string]uint8{"eth0": 0xA, "eth1": 0xB}
	for prefix, lan := range wantLAN {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if st.withRCT != st.sv || st.lans[lan] != st.sv {
			t.Errorf("%s: RCT %d из %d, LAN %v", name, st.withRCT, st.sv, st.lans)
		}
		return
	}
	if st.withRCT != 0 {
		t.Errorf("%s: RCT в файле без PRP: %d", name, st.withRCT)
	}
}
