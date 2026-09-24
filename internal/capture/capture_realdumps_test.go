//go:build realdumps

package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// realDir — реальные дампы относительно корня модуля [05, 11.1].
const realDir = "../../testdata/real"

// realDumpCount — число дампов в наборе [05, 11.1].
const realDumpCount = 71

// realDumps возвращает корень набора (ссылка раскрыта) и пути дампов.
func realDumps(t *testing.T) (root string, files []string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatalf("нет %s: %v", realDir, err)
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".pcap") || strings.HasSuffix(p, ".pcapng")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("обход %s: %v", root, err)
	}
	return root, files
}

// countPcapRecords считает записи классического pcap независимо от Reader.
func countPcapRecords(t *testing.T, path string) uint64 {
	t.Helper()
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	br := bufio.NewReader(fh)
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(br, hdr); err != nil {
		t.Fatal(err)
	}
	var order binary.ByteOrder = binary.LittleEndian
	if hdr[0] == 0xA1 {
		order = binary.BigEndian
	}
	var n uint64
	rec := make([]byte, 16)
	for {
		if _, err := io.ReadFull(br, rec); err != nil {
			if errors.Is(err, io.EOF) {
				return n
			}
			t.Fatalf("%s: запись %d: %v", path, n+1, err)
		}
		if _, err := br.Discard(int(order.Uint32(rec[8:]))); err != nil {
			t.Fatalf("%s: данные записи %d: %v", path, n+1, err)
		}
		n++
	}
}

func TestRealDumps(t *testing.T) {
	root, files := realDumps(t)
	if len(files) != realDumpCount {
		t.Fatalf("дампов %d, ожидалось %d", len(files), realDumpCount)
	}
	var backwards []string
	for _, p := range files {
		t.Run(strings.TrimPrefix(p, root+"/"), func(t *testing.T) {
			f, err := Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			var last uint64
			err = Each(context.Background(), f, func(fr *Frame) error {
				if fr.Num <= last {
					t.Fatalf("номер кадра %d после %d", fr.Num, last)
				}
				last = fr.Num
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			st := f.Stats()
			want := countPcapRecords(t, p)
			if st.Frames+st.Skipped != want || st.Skipped != 0 {
				t.Errorf("Stats = %+v, записей %d", st, want)
			}
			if st.BytesRead != f.Size() {
				t.Errorf("BytesRead = %d, размер %d", st.BytesRead, f.Size())
			}
			if st.Backwards > 0 {
				backwards = append(backwards, p)
			}
			t.Logf("кадров %d, меток назад %d", st.Frames, st.Backwards)
		})
	}
	// метки назад есть ровно в двух файлах [05, 11.1]
	if len(backwards) != 2 {
		t.Errorf("метки назад в файлах %v, ожидалось 2", backwards)
	}
}

func TestRealDumpsMergePairs(t *testing.T) {
	_, files := realDumps(t)
	pairs := 0
	for _, p := range files {
		base := filepath.Base(p)
		if !strings.HasPrefix(base, "eth0_") {
			continue
		}
		p1 := filepath.Join(filepath.Dir(p), "eth1_"+strings.TrimPrefix(base, "eth0_"))
		if _, err := os.Stat(p1); err != nil {
			continue
		}
		pairs++
		a, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Open(p1)
		if err != nil {
			t.Fatal(err)
		}
		var bySrc [2]uint64
		err = Each(context.Background(), NewMerger(a, b), func(fr *Frame) error {
			bySrc[fr.Source]++
			return nil
		})
		_ = a.Close()
		_ = b.Close()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if bySrc[0] != a.Stats().Frames || bySrc[1] != b.Stats().Frames {
			t.Errorf("%s: по источникам %v, в файлах %d и %d",
				p, bySrc, a.Stats().Frames, b.Stats().Frames)
		}
	}
	if pairs == 0 {
		t.Fatal("нет пар eth0/eth1")
	}
	t.Logf("пар eth0/eth1: %d", pairs)
}
