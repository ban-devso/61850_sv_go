//go:build realdumps

package decode_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Приёмка этапа 1 (PLAN): разбор каждого реального дампа сверяется со
// сводкой tools/pyref/svgolden.py из testdata/golden/real. Эталон не
// переписывается вручную, а пересчитывается скриптом.

const (
	goldenDir = "../../testdata/golden/real"
	realDir   = "../../testdata/real"
)

// goldenFile — формат сводки svgolden.py.
type goldenFile struct {
	File       string         `json:"file"`
	Records    int            `json:"records"`
	SVFrames   int            `json:"sv_frames"`
	EtherTypes map[string]int `json:"ethertypes"`
	Streams    []goldenStream `json:"streams"`
	byKey      map[string]*goldenStream
}

type goldenStream struct {
	SvID      string         `json:"svid"`
	Src       string         `json:"src"`
	APPID     int            `json:"appid"`
	Dst       string         `json:"dst"`
	VID       *int           `json:"vid"`
	Frames    int            `json:"frames"`
	ASDUs     int            `json:"asdus"`
	Rate      int            `json:"rate"`
	NoASDU    map[string]int `json:"noasdu"`
	Channels  map[string]int `json:"channels"`
	Tags      map[string]int `json:"tags"`
	Priority  map[string]int `json:"priority"`
	LAN       map[string]int `json:"lan"`
	LSDUOK    int            `json:"lsdu_ok"`
	LSDUBad   int            `json:"lsdu_bad"`
	SmpSynch  map[string]int `json:"smpsynch"`
	ConfRev   map[string]int `json:"confrev"`
	Simulate  int            `json:"simulate"`
	SvIDMixed int            `json:"svid_mixed"`

	smpCntMax int
}

func TestGoldenRealDumps(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(goldenDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 71 {
		t.Fatalf("эталонных сводок %d, ожидается 71", len(paths))
	}
	var problems int
	for _, p := range paths {
		want := readGolden(t, p)
		t.Run(want.File, func(t *testing.T) {
			got, nprob := summarize(t, filepath.Join(realDir, want.File))
			problems += nprob
			compareGolden(t, want, got)
		})
	}
	if problems != 0 {
		t.Errorf("проблем формата на реальных дампах: %d, ожидается 0", problems)
	}
}

func readGolden(t *testing.T, path string) *goldenFile {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // путь из каталога эталонов
	if err != nil {
		t.Fatal(err)
	}
	var g goldenFile
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return &g
}

// summarize разбирает дамп декодером Go и строит сводку в формате svgolden.py.
func summarize(t *testing.T, path string) (*goldenFile, int) {
	t.Helper()
	f, err := capture.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	g := &goldenFile{EtherTypes: map[string]int{}, byKey: map[string]*goldenStream{}}
	var (
		cf       capture.Frame
		df       decode.Frame
		problems int
	)
	for {
		err := f.Next(&cf)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("чтение: %v", err)
		}
		g.Records++
		derr := df.Decode(cf.Data)
		switch {
		case errors.Is(derr, decode.ErrShort):
			g.EtherTypes["short"]++
			continue
		case errors.Is(derr, decode.ErrNotSV):
			g.EtherTypes[fmt.Sprintf("0x%04x", df.EtherType)]++
			continue
		case derr != nil:
			t.Fatalf("кадр %d: %v", cf.Num, derr)
		}
		g.EtherTypes["0x88ba"]++
		g.SVFrames++
		if df.Problems != 0 {
			problems++
			t.Errorf("кадр %d: проблемы формата %08b", cf.Num, df.Problems)
		}
		if len(df.ASDUs) == 0 {
			continue
		}
		addFrame(g, &df)
	}
	for _, s := range g.byKey {
		s.Rate = s.smpCntMax + 1
	}
	return g, problems
}

func addFrame(g *goldenFile, df *decode.Frame) {
	svid := string(df.ASDUs[0].SvID)
	var vid *int
	if v, ok := df.VID(); ok {
		iv := int(v)
		vid = &iv
	}
	src, dst := mac(df.Src), mac(df.Dst)
	key := fmt.Sprintf("%s|%s|%d|%s|%s", svid, src, df.APPID, dst, ptrStr(vid))
	s := g.byKey[key]
	if s == nil {
		s = &goldenStream{
			SvID: svid, Src: src, APPID: int(df.APPID), Dst: dst, VID: vid,
			NoASDU: map[string]int{}, Channels: map[string]int{}, Tags: map[string]int{},
			Priority: map[string]int{}, LAN: map[string]int{},
			SmpSynch: map[string]int{}, ConfRev: map[string]int{},
		}
		g.byKey[key] = s
	}
	s.Frames++
	s.NoASDU[strconv.Itoa(df.NoASDU)]++
	if df.NVLAN > 0 {
		s.Priority[strconv.Itoa(int(df.VLANs[0].Priority))]++
	} else {
		s.Priority["none"]++
	}
	if df.Simulate {
		s.Simulate++
	}
	if df.PRP.Present {
		s.LAN[fmt.Sprintf("0x%X", df.PRP.LanID)]++
		if df.PRP.LSDUOK {
			s.LSDUOK++
		} else {
			s.LSDUBad++
		}
	} else {
		s.LAN["none"]++
	}
	for i := range df.ASDUs {
		a := &df.ASDUs[i]
		s.ASDUs++
		if string(a.SvID) != svid {
			s.SvIDMixed++
		}
		s.Tags[a.Tags.String()]++
		s.smpCntMax = max(s.smpCntMax, int(a.SmpCnt))
		s.SmpSynch[strconv.Itoa(int(a.SmpSynch))]++
		s.ConfRev[strconv.FormatUint(uint64(a.ConfRev), 10)]++
		s.Channels[strconv.Itoa(len(a.SeqData)/8)]++
	}
}

func compareGolden(t *testing.T, want, got *goldenFile) {
	t.Helper()
	if want.Records != got.Records {
		t.Errorf("записей: %d, эталон %d", got.Records, want.Records)
	}
	if want.SVFrames != got.SVFrames {
		t.Errorf("кадров SV: %d, эталон %d", got.SVFrames, want.SVFrames)
	}
	if !reflect.DeepEqual(want.EtherTypes, got.EtherTypes) {
		t.Errorf("EtherType: %v, эталон %v", got.EtherTypes, want.EtherTypes)
	}
	if len(want.Streams) != len(got.byKey) {
		t.Errorf("потоков: %d, эталон %d", len(got.byKey), len(want.Streams))
	}
	for i := range want.Streams {
		w := &want.Streams[i]
		key := fmt.Sprintf("%s|%s|%d|%s|%s", w.SvID, w.Src, w.APPID, w.Dst, ptrStr(w.VID))
		g := got.byKey[key]
		if g == nil {
			t.Errorf("поток %s не найден", key)
			continue
		}
		g.smpCntMax = 0
		if !reflect.DeepEqual(*w, *g) {
			t.Errorf("поток %s:\n получено %+v\n эталон   %+v", key, *g, *w)
		}
	}
}

func ptrStr(p *int) string {
	if p == nil {
		return "none"
	}
	return strconv.Itoa(*p)
}

func mac(b [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}
