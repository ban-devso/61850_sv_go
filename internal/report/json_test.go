package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// jsonDoc — разбор JSON отчёта в тестах. Потоки — без разбора: группы
// метрик analysis выводят часть полей строкой (теги ASDU, LAN).
type jsonDoc struct {
	SchemaVersion    string            `json:"schema_version"`
	Tool             jsonTool          `json:"tool"`
	Run              jsonRun           `json:"run"`
	Files            []jsonFile        `json:"files"`
	Streams          []json.RawMessage `json:"streams"`
	Counts           map[string]uint64 `json:"counts"`
	CountsBySeverity jsonSeverity      `json:"counts_by_severity"`
	Overflow         bool              `json:"overflow"`
	Events           []jsonEvent       `json:"events"`
}

// jsonStreamIn — поля потока, которые проверяют тесты.
type jsonStreamIn struct {
	Index        int          `json:"index"`
	SvID         string       `json:"svid"`
	Src          string       `json:"src"`
	SrcVendor    string       `json:"src_vendor"`
	VLANID       *int         `json:"vlan_id"`
	VLANPriority *int         `json:"vlan_priority"`
	Source       jsonSource   `json:"source"`
	First        string       `json:"first"`
	FirstTS      int64        `json:"first_ts"`
	StartDelay   int64        `json:"start_delay_ns"`
	EndEarly     int64        `json:"end_early_ns"`
	SmpCnt0      jsonSmpCnt0  `json:"smpcnt0"`
	Events       jsonSeverity `json:"events"`
	Counter      struct {
		Tags string `json:"tags"`
	} `json:"counter"`
	PRP struct {
		LANs string `json:"lans"`
	} `json:"prp"`
}

// goFieldName — ключ JSON с заглавной буквы: имя поля Go без тега json
// (с заглавной и строчными буквами; коды событий и E, W, I — ключи map).
var goFieldName = regexp.MustCompile(`"[A-Z]\w*[a-z]\w*":`)

func parseDoc(t *testing.T, data []byte) jsonDoc {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var d jsonDoc
	if err := dec.Decode(&d); err != nil {
		t.Fatalf("JSON: %v\n%s", err, data)
	}
	if k := goFieldName.FindString(string(data)); k != "" {
		t.Errorf("в JSON имя поля Go %s", k)
	}
	return d
}

func writeJSON(t *testing.T, r *Report) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := r.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestWriteJSONSynth — JSON по синтетике: schema_version, запуск и пояс,
// время со смещением, потоки и события.
func TestWriteJSONSynth(t *testing.T) {
	at := time.Date(2026, 9, 25, 10, 0, 0, 0, time.UTC)
	r := Build(pairResult(t), Options{
		Location: msk(t), Vendor: testVendor, Version: "v1", AnalyzedAt: at, Duration: 2 * time.Second,
		Inputs: []Input{{Path: "/d/eth0.pcap", Size: 10}, {Path: "/d/eth1.pcap", Size: 20}},
	})
	data := writeJSON(t, r)
	if !bytes.HasPrefix(data, []byte("{\n\"schema_version\": \"1\",\n")) {
		t.Errorf("начало JSON:\n%.200s", data)
	}
	d := parseDoc(t, data)
	wantRun := jsonRun{
		AnalyzedAt: "2026-09-25T13:00:00.000000+03:00", AnalyzedAtTS: at.UnixNano(), DurationNs: 2e9,
		TimeZone: jsonZone{Name: "Europe/Moscow", Abbrev: "MSK", Offset: "+03:00"},
	}
	if d.SchemaVersion != SchemaVersion || d.Tool != (jsonTool{"svanalyzer", "v1"}) || d.Run != wantRun {
		t.Errorf("шапка %+v %+v %+v", d.SchemaVersion, d.Tool, d.Run)
	}
	if len(d.Files) != 2 || d.Files[0].Path != "/d/eth0.pcap" || d.Files[0].Size != 10 ||
		d.Files[0].First != "2022-11-01T03:00:00.975000+03:00" || d.Files[0].FirstTS != r.Files[0].First.UnixNano() {
		t.Errorf("файлы %+v", d.Files)
	}
	if len(d.Streams) != len(r.Streams) {
		t.Fatalf("потоков %d", len(d.Streams))
	}
	var s jsonStreamIn
	if err := json.Unmarshal(d.Streams[0], &s); err != nil {
		t.Fatal(err)
	}
	if s.Index != 0 || s.SvID != "AMU9" || s.Src != "9c:d3:32:00:00:09" || s.SrcVendor != "PLC Technology Ltd" ||
		s.VLANID == nil || *s.VLANID != 0 || s.VLANPriority == nil || *s.VLANPriority != 4 ||
		s.Source != (jsonSource{0, "A"}) || s.First != "2022-11-01T03:00:00.975000+03:00" ||
		s.Counter.Tags != "80 82 83 85 87" || s.PRP.LANs != "A+B" || s.Events.E == 0 {
		t.Errorf("поток %+v", s)
	}
	if z := s.SmpCnt0; z.Count != 3 || len(z.Times) != 3 || z.First != "2022-11-01T03:00:01.000000+03:00" ||
		z.Last != "2022-11-01T03:00:04.000000+03:00" || z.LastTS != z.Times[2] {
		t.Errorf("smpCnt = 0: %+v", z)
	}
	if d.Counts["PUBLISHER_PAUSE"] == 0 || d.CountsBySeverity.E != r.Counts.E || len(d.Events) != r.NumEvents() {
		t.Errorf("счётчики %v %+v, событий %d", d.Counts, d.CountsBySeverity, len(d.Events))
	}
	for _, e := range d.Events {
		if e.Code == "PUBLISHER_PAUSE" && e.Source.LAN == "A" &&
			(e.Stream != 0 || e.End != "2022-11-01T03:00:03.225000+03:00" || e.SrcVendor == "") {
			t.Errorf("событие %+v", e)
		}
	}
	if !bytes.Contains(data, []byte("\"events\": [\n{")) || !bytes.Contains(data, []byte("\"streams\": [\n{")) {
		t.Errorf("события и потоки не по строке")
	}
}

// TestWriteJSON сверяет JSON событий на собранном вручную результате:
// строковые код, серьёзность и флаги, текст в поясе, источник, время;
// события уровня файла — без svid и src.
func TestWriteJSON(t *testing.T) {
	ts := time.Date(2022, 10, 31, 22, 48, 24, 363000, time.UTC).UnixNano()
	key := analysis.StreamKey{SvID: "AMU9", Src: [6]byte{0x9C, 0xD3, 0x32, 0, 0, 9}, APPID: 0x4000, VID: 2}
	a := analysis.Source{File: 0, LAN: analysis.LANA}
	res := &analysis.Result{
		Files: []analysis.FileInfo{{
			Name: "eth0_dump_01_48_22", Frames: 10, SVFrames: 9, FirstTS: ts, LastTS: ts,
			Role: analysis.RoleLANA,
		}},
		Streams: []analysis.StreamMetrics{{
			Key: key, Source: a, VLANPriority: -1,
			FirstTS: ts, LastTS: ts, StartDelay: 817_000_000, EndEarly: 35_000_000,
		}},
		Events: []analysis.Event{
			{
				Stream: key, Source: a, FrameFile: 0, FrameLAN: analysis.LANA,
				Code: analysis.CodePublisherPause, Severity: analysis.Error,
				StartFrame: 50106, EndFrame: 50107, StartTS: ts - 1000448000, EndTS: ts, Count: 1,
				Before: 3996, After: 0, Dt: 1000448000, LostByTime: 4000, SeqGap: 1,
				PhaseBefore: 881_500, PhaseAfter: 381_500, HasPhase: true,
			},
			{
				Source: analysis.Source{File: 0}, Code: analysis.CodeCaptureTimeBack, Severity: analysis.Warning,
				StartFrame: 7, EndFrame: 7, StartTS: ts, EndTS: ts, Count: 1, Dt: -1500000,
			},
			{
				Stream: key, Source: analysis.Source{File: analysis.CombinedFile, LAN: analysis.LANAB},
				FrameFile: 0, FrameLAN: analysis.LANB,
				Code: analysis.CodePRPLanMissing, Severity: analysis.Error,
				StartFrame: 9, EndFrame: 9, StartTS: ts, EndTS: ts, Count: 1, Before: 17, After: 17,
			},
			{
				Stream: key, Source: a, Code: analysis.CodeDuplicate, Severity: analysis.Error,
				StartTS: ts, EndTS: ts + 2_000_000, Count: 3, Before: 5, After: 5, Dt: 27_000,
			},
		},
	}
	res.Counts[analysis.CodePublisherPause] = 1
	res.Counts[analysis.CodeCaptureTimeBack] = 1
	res.Counts[analysis.CodePRPLanMissing] = 1
	res.Counts[analysis.CodeDuplicate] = 3
	tests := []struct {
		name            string
		loc             *time.Location
		first, dupMsg   string
		start, pauseEnd string
	}{
		{
			"UTC", time.UTC, "2022-10-31T22:48:24.000363Z",
			"дубль smpCnt 5, dt 27 мкс — 3 раза с 2022-10-31 22:48:24.000363 по 22:48:24.002363 UTC",
			"2022-10-31T22:48:22.999915Z", "2022-10-31T22:48:24.000363Z",
		},
		{
			"Europe/Moscow", msk(t), "2022-11-01T01:48:24.000363+03:00",
			"дубль smpCnt 5, dt 27 мкс — 3 раза с 2022-11-01 01:48:24.000363 по 01:48:24.002363 MSK",
			"2022-11-01T01:48:22.999915+03:00", "2022-11-01T01:48:24.000363+03:00",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Build(res, Options{
				Location: tt.loc, Inputs: []Input{{Path: "/d/eth0_dump_01_48_22", Size: 123}},
			})
			data := writeJSON(t, r)
			d := parseDoc(t, data)
			if d.Files[0].Path != "/d/eth0_dump_01_48_22" || d.Files[0].Size != 123 || d.Files[0].First != tt.first ||
				d.Files[0].Role != "lan_a" {
				t.Errorf("файл %+v", d.Files[0])
			}
			var s jsonStreamIn
			if err := json.Unmarshal(d.Streams[0], &s); err != nil {
				t.Fatal(err)
			}
			if s.StartDelay != 817_000_000 || s.EndEarly != 35_000_000 || s.VLANID == nil || *s.VLANID != 2 ||
				s.VLANPriority != nil || s.SrcVendor != "" || s.SmpCnt0.Times == nil || s.SmpCnt0.First != "" {
				t.Errorf("поток %+v", s)
			}
			if !bytes.Contains(data, []byte(`"vlan_priority":null`)) || !bytes.Contains(data, []byte(`"times_ns":[]`)) {
				t.Errorf("null и [] в потоке:\n%s", d.Streams[0])
			}
			if len(d.Counts) != 4 || d.Counts["PUBLISHER_PAUSE"] != 1 || d.Counts["DUPLICATE"] != 3 ||
				d.CountsBySeverity != (jsonSeverity{E: 5, W: 1}) {
				t.Errorf("счётчики %v %+v", d.Counts, d.CountsBySeverity)
			}
			if len(d.Events) != 4 {
				t.Fatalf("событий %d", len(d.Events))
			}
			e := d.Events[0]
			want := jsonEvent{
				Code: "PUBLISHER_PAUSE", Severity: "E",
				Message: "пауза публикации 1000,4 мс: smpCnt 3996 → 0, разрыв PRP SeqNr 1, " +
					"потеряно ≈ 4000 отсчётов, φ 881,5 мкс → 381,5 мкс",
				Stream: 0, SvID: "AMU9", Src: "9c:d3:32:00:00:09", Source: jsonSource{0, "A"}, Frame: jsonSource{0, "A"},
				Start: tt.start, End: tt.pauseEnd, StartTS: ts - 1000448000, EndTS: ts,
				StartFrame: 50106, EndFrame: 50107, Count: 1,
				Before: 3996, DtNs: 1000448000, LostByTime: 4000, SeqGap: 1, Flags: []string{},
			}
			if e.PhaseBefore == nil || e.PhaseAfter == nil || *e.PhaseBefore != 881_500 || *e.PhaseAfter != 381_500 {
				t.Errorf("φ до и после паузы: %v, %v", e.PhaseBefore, e.PhaseAfter)
			}
			e.PhaseBefore, e.PhaseAfter = nil, nil
			if e.Flags == nil || len(e.Flags) != 0 {
				t.Errorf("флаги %v", e.Flags)
			}
			e.Flags = want.Flags
			if !equalJSON(e, want) {
				t.Errorf("событие\n%+v\nожидается\n%+v", e, want)
			}
			if f := d.Events[1]; f.PhaseBefore != nil || f.SvID != "" || f.Src != "" || f.Stream != -1 ||
				f.Source != (jsonSource{0, "none"}) || f.Message != "метка времени кадра назад на 1,5 мс" ||
				f.Frame != f.Source {
				t.Errorf("событие файла %+v", f)
			}
			if m := d.Events[2]; m.Source != (jsonSource{-1, "A+B"}) || m.Frame != (jsonSource{0, "B"}) ||
				m.Stream != -1 || m.Message != "отсчёт smpCnt 17 только в LAN B, нет в LAN A" {
				t.Errorf("событие объединённого потока %+v", m)
			}
			if m := d.Events[3]; m.Message != tt.dupMsg {
				t.Errorf("интервал\n%q\nожидается\n%q", m.Message, tt.dupMsg)
			}
		})
	}
}

func equalJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// errWriter отказывает после n байт.
type errWriter struct{ n int }

var errWrite = errors.New("запись отклонена")

func (w *errWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		return 0, errWrite
	}
	w.n -= len(p)
	return len(p), nil
}

func TestWriteJSONError(t *testing.T) {
	r := Build(pairResult(t), Options{Location: time.UTC})
	if err := r.WriteJSON(&errWriter{n: 10}); !errors.Is(err, errWrite) {
		t.Errorf("ошибка %v", err)
	}
	if !strings.Contains(string(writeJSON(t, r)), "\"overflow\": false") {
		t.Error("нет overflow")
	}
}
