package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// qualityResult — поток 4000/1 без RCT, 2 с, с HSR: test и invalid канала
// 2 с кадра 6000, derived каналов 4 и 8, смена датасета 8 → 4 → 8 каналов
// без смены confRev и один кадр с неверным LSDUsize HSR.
func qualityResult(t testing.TB) *analysis.Result {
	t.Helper()
	c := svtest.StreamLE("AMU1", 8000)
	c.PRP = nil
	c.Template = &svtest.Frame{HSR: &svtest.HSR{LSDUSize: -1}}
	pkts := svtest.Generate(c,
		svtest.Defect{Kind: svtest.DefectQuality, At: 0, N: 3, Value: 0x2000},
		svtest.Defect{Kind: svtest.DefectQuality, At: 0, N: 7, Value: 0x2000},
		svtest.Defect{Kind: svtest.DefectQuality, At: 6000, N: 1, Value: 0x0802},
		svtest.Defect{Kind: svtest.DefectChannels, At: 7000, Value: 4},
		svtest.Defect{Kind: svtest.DefectChannels, At: 7100, Value: 8},
	)
	f := svtest.NewFrame("AMU1", 7500%4000)
	f.HSR = &svtest.HSR{LSDUSize: 10}
	svtest.SetQuality(f.ASDUs[0].SeqData, 1, 0x0802)
	svtest.SetQuality(f.ASDUs[0].SeqData, 3, 0x2000)
	svtest.SetQuality(f.ASDUs[0].SeqData, 7, 0x2000)
	pkts[7500].Data = f.Encode()
	return analyze(t, []string{"file0.pcap"}, pkts)
}

func TestStreamQuality(t *testing.T) {
	r := Build(qualityResult(t), Options{Location: time.UTC, Version: "v1.2.3"})
	s := findStream(t, r, "AMU1", "none")
	want := Quality{
		ASDUs: 8000, InvalidShare: 2000.0 / 8000, Attrs: "invalid test derived", Derived: "4, 8",
		Changes: 1, SizeChanges: 2,
	}
	if s.Quality != want {
		t.Errorf("quality %+v\nожидается %+v", s.Quality, want)
	}
	if s.HSR != (HSR{Frames: 8000, LSDUBad: 1}) {
		t.Errorf("HSR %+v", s.HSR)
	}

	b := writeXLSX(t, r)
	header := streamHeader(r)
	hdr, _ := b.checkTable(t, r, SheetStreams, header, len(r.Streams))
	row := hdr + 1 + s.Index
	for _, c := range []struct{ name, want string }{
		{"quality: признаки", "invalid test derived"},
		{"Каналы derived", "4, 8"},
	} {
		if got := b.cellString(t, SheetStreams, colIndex(t, header, c.name), row); got != c.want {
			t.Errorf("%s = %q, ожидается %q", c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		name string
		want float64
	}{
		{"quality: доля invalid", 0.25},
		{"quality: доля questionable", 0},
		{"Смен quality (QUALITY)", 1},
		{"Смен размера seqData", 2},
		{"HSR: кадры", 8000},
		{"HSR: LSDU bad", 1},
	} {
		if got := b.cellNumber(t, SheetStreams, colIndex(t, header, c.name), row); got != c.want {
			t.Errorf("%s = %v, ожидается %v", c.name, got, c.want)
		}
	}
}

func TestWriteJSONDataset(t *testing.T) {
	r := Build(qualityResult(t), Options{Location: time.UTC})
	d := parseDoc(t, writeJSON(t, r))
	var s struct {
		Dataset struct {
			SizeChanges uint64 `json:"size_changes"`
			Quality     struct {
				ASDUs    uint64            `json:"asdus"`
				Invalid  uint64            `json:"invalid"`
				Attrs    map[string]uint64 `json:"attrs"`
				Derived  []int             `json:"derived_channels"`
				Channels []struct {
					Channel int               `json:"channel"`
					ASDUs   map[string]uint64 `json:"asdus"`
				} `json:"channels"`
			} `json:"quality"`
			HSR analysis.HSRMetrics `json:"hsr"`
		} `json:"dataset"`
	}
	if err := json.Unmarshal(d.Streams[0], &s); err != nil {
		t.Fatal(err)
	}
	q := s.Dataset.Quality
	if s.Dataset.SizeChanges != 2 || q.ASDUs != 8000 || q.Invalid != 2000 || q.Attrs["test"] != 2000 ||
		q.Attrs["derived"] != 8000 || len(q.Attrs) != analysis.NumQualityAttrs || len(q.Derived) != 2 {
		t.Errorf("dataset %+v", s.Dataset)
	}
	if len(q.Channels) != 3 || q.Channels[0].Channel != 2 || q.Channels[0].ASDUs["invalid"] != 2000 {
		t.Errorf("по каналам %+v", q.Channels)
	}
	if s.Dataset.HSR.Frames != 8000 || s.Dataset.HSR.LSDUBad != 1 {
		t.Errorf("HSR %+v", s.Dataset.HSR)
	}
	var channels []int32
	for _, e := range d.Events {
		if e.Code == "QUALITY" {
			channels = append(channels, e.Channel)
			if !strings.HasPrefix(e.Message, "quality канала 2: good → invalid test") {
				t.Errorf("текст %q", e.Message)
			}
		}
	}
	if len(channels) != 1 || channels[0] != 2 {
		t.Errorf("каналы событий QUALITY %v", channels)
	}
}

// Пустые списки quality в JSON — [], а не null.
func TestWriteJSONDatasetEmpty(t *testing.T) {
	r := Build(pairResult(t), Options{Location: time.UTC})
	data := string(writeJSON(t, r))
	if !strings.Contains(data, `"channels":[]`) || !strings.Contains(data, `"derived_channels":[]`) {
		t.Error("нет пустых списков quality")
	}
}
