//go:build realdumps

package analysis

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Приёмка 2.2 на реальных дампах: частота каждого потока совпадает
// с эталоном svgolden.py (rate = max smpCnt + 1 по всему файлу), источник
// вывода — перенос smpCnt по таблице, число потоков совпадает, каркас
// событий не выдаёт.

// goldenRates — поля сводки svgolden.py, нужные анализу.
type goldenRates struct {
	File    string `json:"file"`
	Streams []struct {
		SvID  string `json:"svid"`
		Src   string `json:"src"`
		APPID int    `json:"appid"`
		Dst   string `json:"dst"`
		VID   *int   `json:"vid"`
		Rate  int    `json:"rate"`
		Frame int    `json:"frames"`
	} `json:"streams"`
}

func macStr(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

func TestRealDumpsRate(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(goldenDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 71 {
		t.Fatalf("эталонных сводок %d, ожидается 71", len(paths))
	}
	var streams, mismatched, confirmed int
	rates := map[int]int{}
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // путь из каталога эталонов
		if err != nil {
			t.Fatal(err)
		}
		var g goldenRates
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		t.Run(g.File, func(t *testing.T) {
			res := runReal(t, DefaultConfig(), g.File)
			if len(res.Streams) != len(g.Streams) {
				t.Fatalf("потоков %d, в эталоне %d: %v", len(res.Streams), len(g.Streams), streamList(res))
			}
			byKey := map[string]*StreamMetrics{}
			for i := range res.Streams {
				m := &res.Streams[i]
				k := m.Key
				byKey[fmt.Sprintf("%s|%s|%d|%s|%d", k.SvID, macStr(k.Src), k.APPID, macStr(k.Dst), k.VID)] = m
			}
			for _, gs := range g.Streams {
				vid := NoVLAN
				if gs.VID != nil {
					vid = uint16(*gs.VID) //nolint:gosec // VID 12 бит
				}
				k := fmt.Sprintf("%s|%s|%d|%s|%d", gs.SvID, gs.Src, gs.APPID, gs.Dst, vid)
				m := byKey[k]
				if m == nil {
					t.Errorf("нет потока %s", k)
					continue
				}
				streams++
				rates[m.Rate]++
				if m.RateFlags&RateConfirmed != 0 {
					confirmed++
				}
				if m.Rate != gs.Rate || m.RateBy != RateWrap {
					t.Errorf("%s: частота %d (%d, флаги %03b, max %d, оценка %.1f), эталон %d",
						gs.SvID, m.Rate, m.RateBy, m.RateFlags, m.MaxSmpCnt, m.RateEstimate, gs.Rate)
				}
				if m.Frames != uint64(gs.Frame) {
					t.Errorf("%s: кадров %d, эталон %d", gs.SvID, m.Frames, gs.Frame)
				}
				if m.RateMismatch {
					mismatched++
					t.Logf("%s: оценка по медиане dt %.1f расходится с %d", gs.SvID, m.RateEstimate, m.Rate)
				}
			}
			wantCodes(t, res)
		})
	}
	t.Logf("потоков %d (по частотам %v), подтверждено переносом после прогрева %d, "+
		"с расхождением оценки по медиане dt %d", streams, rates, confirmed, mismatched)
}
