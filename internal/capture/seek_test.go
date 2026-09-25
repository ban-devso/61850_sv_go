package capture

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// seekPackets — кадры для проверки чтения с середины: 300 кадров потока
// 4000/1, в pcapng — поочерёдно на двух интерфейсах.
func seekPackets() []svtest.Packet {
	pkts := svtest.Generate(svtest.StreamLE("AMU1", 150))
	for i := range pkts {
		pkts[i].Iface = i % 2
	}
	return pkts
}

// writeDump пишет дамп нужного формата во временный файл.
func writeDump(t *testing.T, ng bool, pkts []svtest.Packet) string {
	t.Helper()
	var buf bytes.Buffer
	var err error
	if ng {
		err = svtest.WritePcapNG(&buf, pkts, []svtest.NgInterface{
			{Name: "eth0"}, {Name: "eth1", TSResolution: 9},
		})
	} else {
		err = svtest.WritePcap(&buf, pkts, svtest.PcapOptions{Nanosecond: true})
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dump.pcap")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// readFile читает весь файл и возвращает кадры с позициями и формат.
func readFile(t *testing.T, path string) ([]got, []Position, Format) {
	t.Helper()
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var (
		frames []got
		pos    []Position
		fr     Frame
	)
	for f.Next(&fr) == nil {
		frames = append(frames, got{
			num: fr.Num, ts: fr.TS, data: bytes.Clone(fr.Data),
			orig: fr.OrigLen, fcsLen: fr.FCSLen, iface: fr.Iface,
		})
		pos = append(pos, fr.Position())
	}
	return frames, pos, f.Format()
}

func TestOpenAt(t *testing.T) {
	for _, tc := range []struct {
		name string
		ng   bool
	}{{name: "pcap", ng: false}, {name: "pcapng", ng: true}} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeDump(t, tc.ng, seekPackets())
			all, pos, format := readFile(t, path)
			if len(all) != 300 {
				t.Fatalf("кадров %d", len(all))
			}
			if !format.Seekable() {
				t.Fatal("формат одной секции должен допускать чтение с середины")
			}
			for _, k := range []int{0, 1, 137, 299} {
				f, err := OpenAt(path, format, pos[k])
				if err != nil {
					t.Fatal(err)
				}
				rest, err := readAll(t, f)
				_ = f.Close()
				if err != nil {
					t.Fatal(err)
				}
				checkFrames(t, rest, all[k:])
			}
		})
	}
}

func TestFrameOffset(t *testing.T) {
	path := writeDump(t, false, seekPackets()[:3])
	_, pos, _ := readFile(t, path)
	// Заголовок pcap 24 байта, запись — 16 байт заголовка и кадр.
	if pos[0].Offset != pcapHdrLen || pos[0].Num != 1 {
		t.Fatalf("первый кадр: %+v", pos[0])
	}
	if pos[1].Offset <= pos[0].Offset+pcapRecLen || pos[2].Num != 3 {
		t.Fatalf("позиции %+v", pos)
	}
}

func TestOpenAtNotSeekable(t *testing.T) {
	// Две секции pcapng подряд: список интерфейсов второй секции свой.
	pkts := seekPackets()[:10]
	var buf bytes.Buffer
	for range 2 {
		if err := svtest.WritePcapNG(&buf, pkts, []svtest.NgInterface{{}, {}}); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "two.pcapng")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	all, pos, format := readFile(t, path)
	if len(all) != 20 {
		t.Fatalf("кадров %d", len(all))
	}
	if format.Seekable() {
		t.Fatal("две секции: чтение с середины не поддерживается")
	}
	if _, err := OpenAt(path, format, pos[3]); !errors.Is(err, ErrNotSeekable) {
		t.Fatalf("ошибка %v, ожидалась ErrNotSeekable", err)
	}
	if _, err := OpenAt(path, Format{}, pos[3]); !errors.Is(err, ErrNotSeekable) {
		t.Fatalf("пустой формат: %v", err)
	}
}
