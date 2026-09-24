//go:build realdumps

package decode

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// realDir — каталог реальных дампов; переопределяется SVANALYZER_REAL.
func realDir() string {
	if d := os.Getenv("SVANALYZER_REAL"); d != "" {
		return d
	}
	return filepath.Join("..", "..", "testdata", "real")
}

// pcapReader — минимальное чтение классического pcap (internal/capture
// пока не готов). Поддерживаются оба порядка байт и обе точности времени.
type pcapReader struct {
	r   *bufio.Reader
	bo  binary.ByteOrder
	buf []byte
	hdr [16]byte
}

func newPcapReader(r io.Reader) (*pcapReader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var gh [24]byte
	if _, err := io.ReadFull(br, gh[:]); err != nil {
		return nil, err
	}
	p := &pcapReader{r: br}
	switch binary.LittleEndian.Uint32(gh[:]) {
	case 0xA1B2C3D4, 0xA1B23C4D:
		p.bo = binary.LittleEndian
	case 0xD4C3B2A1, 0x4D3CB2A1:
		p.bo = binary.BigEndian
	default:
		return nil, errors.New("не классический pcap")
	}
	if lt := p.bo.Uint32(gh[20:]); lt != 1 {
		return nil, errors.New("linktype не Ethernet")
	}
	return p, nil
}

// next возвращает очередной кадр; срез действителен до следующего вызова.
func (p *pcapReader) next() ([]byte, error) {
	if _, err := io.ReadFull(p.r, p.hdr[:]); err != nil {
		return nil, err
	}
	n := int(p.bo.Uint32(p.hdr[8:]))
	if cap(p.buf) < n {
		p.buf = make([]byte, n)
	}
	p.buf = p.buf[:n]
	if _, err := io.ReadFull(p.r, p.buf); err != nil {
		return nil, err
	}
	return p.buf, nil
}

// fileStat — сводка разбора одного дампа.
type fileStat struct {
	frames, sv, short, asdus, withRCT, lsduBad int
	problems                                   [numProblems]int
	invalidASDU                                int
	tags                                       TagSet
	lans                                       map[uint8]int
	tails                                      map[int]int // PayloadLen − Length
}

func scanDump(t *testing.T, path string) fileStat {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatalf("открытие: %v", err)
	}
	defer func() { _ = fh.Close() }()
	pr, err := newPcapReader(fh)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	st := fileStat{lans: map[uint8]int{}, tails: map[int]int{}}
	var f Frame
	for {
		data, err := pr.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("чтение: %v", err)
		}
		st.frames++
		switch err := f.Decode(data); {
		case errors.Is(err, ErrNotSV):
			continue
		case errors.Is(err, ErrShort):
			st.short++
			continue
		}
		st.add(&f)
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
	var totalFrames, totalSV, totalASDU int
	for _, path := range files {
		st := scanDump(t, path)
		totalFrames += st.frames
		totalSV += st.sv
		totalASDU += st.asdus
		name := filepath.Base(path)
		t.Logf("%s: кадров %d, SV %d, ASDU %d, RCT %d, LAN %v, хвост %v, теги %s",
			name, st.frames, st.sv, st.asdus, st.withRCT, st.lans, st.tails, st.tags)
		checkDump(t, name, &st)
	}
	t.Logf("итого: файлов %d, кадров %d, SV %d, ASDU %d",
		len(files), totalFrames, totalSV, totalASDU)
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
