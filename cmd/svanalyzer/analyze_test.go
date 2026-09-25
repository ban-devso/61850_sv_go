package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// jsonResult — разбор JSON analyze для тестов.
type jsonResult struct {
	Tool     jsonTool          `json:"tool"`
	Files    []jsonFile        `json:"files"`
	Streams  []jsonStreamIn    `json:"streams"`
	Counts   map[string]uint64 `json:"counts"`
	Overflow bool              `json:"overflow"`
	Events   []jsonEventIn     `json:"events"`
}

// jsonStreamIn — поток при разборе: поля с типами, которые выводятся
// строкой (теги ASDU, LAN), — без разбора.
type jsonStreamIn struct {
	jsonStream
	Counter json.RawMessage `json:"counter"`
	PRP     json.RawMessage `json:"prp"`
}

// goFieldName — ключ JSON с заглавной буквы: имя поля Go без тега json.
var goFieldName = regexp.MustCompile(`"[A-Z]\w*":`)

// jsonEventIn — событие при разборе: строковые поля вместо типов analysis.
type jsonEventIn struct {
	Code       string     `json:"code"`
	Severity   string     `json:"severity"`
	Message    string     `json:"message"`
	SvID       string     `json:"svid"`
	Src        string     `json:"src"`
	Source     jsonSource `json:"source"`
	Frame      jsonSource `json:"frame"`
	Start      string     `json:"start"`
	End        string     `json:"end"`
	StartTS    int64      `json:"start_ts"`
	EndTS      int64      `json:"end_ts"`
	StartFrame uint64     `json:"start_frame"`
	EndFrame   uint64     `json:"end_frame"`
	Count      uint32     `json:"count"`
	Before     int64      `json:"before"`
	After      int64      `json:"after"`
	DtNs       int64      `json:"dt_ns"`
	LostByCnt  int64      `json:"lost_by_cnt"`
	LostByTime int64      `json:"lost_by_time"`
	Seconds    int32      `json:"seconds"`
	SeqGap     int32      `json:"seq_gap"`
	Flags      []string   `json:"flags"`
	// φ до и после разрыва; nil — null.
	PhaseBefore *int64 `json:"phase_before_ns"`
	PhaseAfter  *int64 `json:"phase_after_ns"`
}

func parseResult(t *testing.T, data []byte) jsonResult {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r jsonResult
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("JSON: %v\n%s", err, data)
	}
	return r
}

// analyzeStream — поток 4000/1 по LAN A и B, 2 с: частота выводится
// переносом smpCnt.
func analyzeStream(svID string, mac byte) []svtest.Packet {
	c := svtest.StreamLE(svID, 8000)
	c.Src = svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, mac}
	c.StartSmpCnt = 3900
	return svtest.Generate(c)
}

// analyzePair пишет eth0 (LAN A) и eth1 (LAN B) с двумя потоками.
func analyzePair(t *testing.T) (eth0, eth1 string) {
	t.Helper()
	pkts := svtest.Mix(analyzeStream("AMU1", 1), analyzeStream("AMU2", 2))
	a, b, _ := svtest.SplitPRP(pkts)
	return svtest.TempPcap(t, "eth0.pcap", a), svtest.TempPcap(t, "eth1.pcap", b)
}

func runAnalyzeCmd(t *testing.T, ctx context.Context, args ...string) (out, errOut string, err error) {
	t.Helper()
	var o, e bytes.Buffer
	err = run(ctx, append([]string{"analyze"}, args...), &o, &e)
	return o.String(), e.String(), err
}

func TestAnalyzeOneFile(t *testing.T) {
	eth0, _ := analyzePair(t)
	out, errOut, err := runAnalyzeCmd(t, t.Context(), eth0)
	if err != nil {
		t.Fatalf("%v; stderr: %s", err, errOut)
	}
	r := parseResult(t, []byte(out))
	if k := goFieldName.FindString(out); k != "" {
		t.Errorf("в JSON имя поля Go %s", k)
	}
	if !strings.Contains(out, `"tags":"80 82 83 85 87"`) || !strings.Contains(out, `"lans":"A"`) {
		t.Errorf("теги ASDU и LAN не строкой:\n%s", out)
	}
	if r.Tool.Name != "svanalyzer" || len(r.Files) != 1 || r.Files[0].Name != "eth0.pcap" ||
		r.Files[0].Path != eth0 || r.Files[0].Frames != 16000 || r.Files[0].SVFrames != 16000 {
		t.Fatalf("файлы %+v", r.Files)
	}
	if fi, _ := os.Stat(eth0); r.Files[0].Size != fi.Size() {
		t.Errorf("размер %d, ожидается %d", r.Files[0].Size, fi.Size())
	}
	if len(r.Streams) != 2 {
		t.Fatalf("потоков %d", len(r.Streams))
	}
	s := r.Streams[0]
	if s.SvID != "AMU1" || s.Src != "9c:d3:32:00:00:01" || s.Dst != "01:0c:cd:04:00:00" ||
		s.APPID != "0x4000" || s.VLANID == nil || *s.VLANID != 0 ||
		s.Source != (jsonSource{File: 0, LAN: "A"}) {
		t.Errorf("идентификация %+v", s)
	}
	// smpCnt с 3900: нули — кадры 100 и 4100.
	if s.VLANPriority == nil || *s.VLANPriority != 4 || s.SmpCnt0.Count != 2 || len(s.SmpCnt0.Times) != 2 ||
		s.SmpCnt0.First != svtest.Epoch+1000*int64(time.Millisecond) {
		t.Errorf("priority и моменты smpCnt = 0 %+v", s)
	}
	if s.Frames != 8000 || s.ASDUs != 8000 || s.NoASDU != 1 || s.Rate != 4000 || s.RateBy != "wrap" {
		t.Errorf("кадры и частота %+v", s)
	}
	if s.First != "2022-11-01T00:00:00.975000Z" || s.FirstTS != svtest.Epoch+975*int64(time.Millisecond) {
		t.Errorf("первый кадр %s (%d)", s.First, s.FirstTS)
	}
	if r.Events == nil || r.Counts == nil || r.Overflow {
		t.Errorf("события %v, счётчики %v, переполнение %v", r.Events, r.Counts, r.Overflow)
	}
	for _, want := range []string{"analyze завершён", "streams=2", "frames=16000", "peak_rss_mb=", "frames_per_s="} {
		if !strings.Contains(errOut, want) {
			t.Errorf("сводка без %q:\n%s", want, errOut)
		}
	}
}

func TestAnalyzePairJSONFile(t *testing.T) {
	eth0, eth1 := analyzePair(t)
	jsonPath := filepath.Join(t.TempDir(), "out.json")
	out, errOut, err := runAnalyzeCmd(t, t.Context(), eth0, "--json", jsonPath, eth1)
	if err != nil {
		t.Fatalf("%v; stderr: %s", err, errOut)
	}
	if out != "" {
		t.Errorf("вывод в stdout при --json: %q", out)
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	r := parseResult(t, data)
	if len(r.Files) != 2 || r.Files[0].Name != "eth0.pcap" || r.Files[1].Name != "eth1.pcap" {
		t.Fatalf("файлы %+v", r.Files)
	}
	got := map[jsonSource]int{}
	for _, s := range r.Streams {
		got[s.Source]++ // объединённые A+B (file −1) — забота группы PRP
	}
	if got[jsonSource{0, "A"}] != 2 || got[jsonSource{1, "B"}] != 2 {
		t.Errorf("потоки по источникам %v", got)
	}
}

func TestAnalyzeConfig(t *testing.T) {
	eth0, _ := analyzePair(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("max_events: 7\nwarmup_max_asdu: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := runAnalyzeCmd(t, t.Context(), "--config", cfgPath, "--print-config")
	if err != nil {
		t.Fatalf("%v; stderr: %s", err, errOut)
	}
	if !strings.Contains(out, "\nmax_events: 7\n") || !strings.Contains(out, "\nwhole_second_tol: \"5ms\"\n") {
		t.Errorf("print-config:\n%s", out)
	}

	// Буфер прогрева 10 ASDU кончается до переноса smpCnt: частота — по
	// медиане dt, а не по переносу, как с порогами по умолчанию.
	out, errOut, err = runAnalyzeCmd(t, t.Context(), eth0, "--config", cfgPath)
	if err != nil {
		t.Fatalf("%v; stderr: %s", err, errOut)
	}
	r := parseResult(t, []byte(out))
	if s := r.Streams[0]; s.Rate != 4000 || s.RateBy == "wrap" && len(s.RateFlags) == 0 {
		t.Errorf("конфиг не применён: частота %d (%s, %v)", s.Rate, s.RateBy, s.RateFlags)
	}
}

func TestAnalyzeErrors(t *testing.T) {
	eth0, _ := analyzePair(t)
	dir := t.TempDir()
	badCfg := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badCfg, []byte("foo: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	notDump := filepath.Join(dir, "x.pcap")
	if err := os.WriteFile(notDump, []byte("не дамп"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"нет файлов", nil, "нужен хотя бы один файл"},
		{"несуществующий файл", []string{eth0, eth0 + ".нет"}, "открытие дампа"},
		{"не дамп", []string{notDump}, "analyze"},
		{"неизвестный ключ конфига", []string{eth0, "--config", badCfg}, `неизвестный ключ "foo"`},
		{"нет конфига", []string{eth0, "--config", filepath.Join(dir, "нет.yaml")}, "конфиг"},
		{"неизвестный флаг", []string{"--foo", eth0}, "flag provided but not defined"},
		{"JSON в несуществующий каталог", []string{eth0, "--json", filepath.Join(dir, "нет", "o.json")}, "запись JSON"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := runAnalyzeCmd(t, t.Context(), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ошибка %v, ожидается с %q", err, tt.want)
			}
			if out != "" {
				t.Errorf("вывод в stdout: %q", out)
			}
		})
	}
}

func TestAnalyzeCanceled(t *testing.T) {
	eth0, _ := analyzePair(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := runAnalyzeCmd(t, ctx, eth0)
	if err == nil || !strings.Contains(err.Error(), "прервано") {
		t.Fatalf("ошибка %v", err)
	}
}

func TestAnalyzeHelp(t *testing.T) {
	out, errOut, err := runAnalyzeCmd(t, t.Context(), "-h")
	if err != nil || out != "" || !strings.Contains(errOut, "-json") || !strings.Contains(errOut, "-config") {
		t.Errorf("err %v, stdout %q, stderr %q", err, out, errOut)
	}
}

// TestCountsBySeverity: итог по серьёзности учитывает серьёзность событий,
// а не только кода: артефакт старта PRP_SEQ_GAP — I, SMPCNT0_PHASE — W или E.
func TestCountsBySeverity(t *testing.T) {
	res := &analysis.Result{Events: []analysis.Event{
		{Code: analysis.CodePRPSeqGap, Severity: analysis.Info, Count: 3},
		{Code: analysis.CodePRPSeqGap, Severity: analysis.Warning, Count: 1},
		{Code: analysis.CodePRPLanMissing, Severity: analysis.Info, Count: 2},
		{Code: analysis.CodeSmpCnt0Phase, Severity: analysis.Error, Count: 1},
		{Code: analysis.CodeSmpCnt0Phase, Severity: analysis.Warning, Count: 2},
	}}
	res.Counts[analysis.CodePRPSeqGap] = 5 // одно событие W сверх лимита
	res.Counts[analysis.CodePRPLanMissing] = 2
	res.Counts[analysis.CodeSmpCnt0Phase] = 3
	got := countsBySeverity(res)
	want := map[analysis.Severity]uint64{analysis.Error: 1, analysis.Warning: 4, analysis.Info: 5}
	for sev, n := range want {
		if got[sev] != n {
			t.Errorf("%s: %d, ожидается %d", sev, got[sev], n)
		}
	}
	if n := codeCount(res, analysis.CodePRPSeqGap, analysis.Warning); n != 2 {
		t.Errorf("PRP_SEQ_GAP W: %d, ожидается 2", n)
	}
}

// TestWriteResult сверяет JSON события: строковые код, серьёзность и флаги,
// текст, источник и время; события уровня файла — без svid и src.
func TestWriteResult(t *testing.T) {
	ts := time.Date(2022, 11, 1, 22, 48, 24, 363000, time.UTC).UnixNano()
	key := analysis.StreamKey{SvID: "AMU9", Src: [6]byte{0x9C, 0xD3, 0x32, 0, 0, 9}, APPID: 0x4000, VID: 2}
	res := &analysis.Result{
		Files: []analysis.FileInfo{{Name: "eth0_dump_01_48_22", Frames: 10, SVFrames: 9, FirstTS: ts, LastTS: ts}},
		Streams: []analysis.StreamMetrics{{
			Key: key, Source: analysis.Source{File: 0, LAN: analysis.LANA},
			FirstTS: ts, LastTS: ts, StartDelay: 817_000_000, EndEarly: 35_000_000,
		}},
		Events: []analysis.Event{
			{
				Stream: key, Source: analysis.Source{File: 0, LAN: analysis.LANA},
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
				FrameFile: 1, FrameLAN: analysis.LANB,
				Code: analysis.CodePRPLanMissing, Severity: analysis.Error,
				StartFrame: 9, EndFrame: 9, StartTS: ts, EndTS: ts, Count: 1, Before: 17, After: 17,
			},
		},
	}
	res.Counts[analysis.CodePublisherPause] = 1
	res.Counts[analysis.CodeCaptureTimeBack] = 1
	res.Counts[analysis.CodePRPLanMissing] = 1
	var buf bytes.Buffer
	if err := writeResult(&buf, res, []inputFile{{path: "/d/eth0_dump_01_48_22", size: 123}}); err != nil {
		t.Fatal(err)
	}
	r := parseResult(t, buf.Bytes())
	if r.Files[0].Path != "/d/eth0_dump_01_48_22" || r.Files[0].Size != 123 ||
		r.Files[0].First != "2022-11-01T22:48:24.000363Z" {
		t.Errorf("файл %+v", r.Files[0])
	}
	if len(r.Streams) != 1 || r.Streams[0].StartDelay != 817_000_000 || r.Streams[0].EndEarly != 35_000_000 {
		t.Errorf("края потока %+v", r.Streams)
	}
	if !strings.Contains(buf.String(), `"start_delay_ns":817000000`) {
		t.Errorf("нет start_delay_ns:\n%s", buf.String())
	}
	if len(r.Counts) != 3 || r.Counts["PUBLISHER_PAUSE"] != 1 || r.Counts["CAPTURE_TIME_BACK"] != 1 {
		t.Errorf("счётчики %v", r.Counts)
	}
	if len(r.Events) != 3 {
		t.Fatalf("событий %d", len(r.Events))
	}
	e := r.Events[0]
	want := jsonEventIn{
		Code: "PUBLISHER_PAUSE", Severity: "E",
		Message: "пауза публикации 1000,4 мс: smpCnt 3996 → 0, разрыв PRP SeqNr 1, потеряно ≈ 4000 отсчётов, " +
			"φ 881,5 мкс → 381,5 мкс",
		SvID: "AMU9", Src: "9c:d3:32:00:00:09", Source: jsonSource{File: 0, LAN: "A"},
		Start: "2022-11-01T22:48:22.999915Z", End: "2022-11-01T22:48:24.000363Z",
		StartTS: ts - 1000448000, EndTS: ts, StartFrame: 50106, EndFrame: 50107, Count: 1,
		Before: 3996, DtNs: 1000448000, LostByTime: 4000, SeqGap: 1, Flags: []string{},
	}
	if e.Message != want.Message || e.Code != want.Code || e.Src != want.Src || e.Start != want.Start ||
		e.Source != want.Source || e.DtNs != want.DtNs || e.Flags == nil || len(e.Flags) != 0 {
		t.Errorf("событие\n%+v\nожидается\n%+v", e, want)
	}
	if e.PhaseBefore == nil || e.PhaseAfter == nil || *e.PhaseBefore != 881_500 || *e.PhaseAfter != 381_500 {
		t.Errorf("φ до и после паузы: %v, %v", e.PhaseBefore, e.PhaseAfter)
	}
	if f := r.Events[1]; f.PhaseBefore != nil || f.PhaseAfter != nil {
		t.Errorf("φ у события без φ: %v, %v", f.PhaseBefore, f.PhaseAfter)
	}
	if f := r.Events[1]; f.SvID != "" || f.Src != "" || f.Source != (jsonSource{File: 0, LAN: "none"}) ||
		f.Message != "метка времени кадра назад на 1,5 мс" || f.Frame != f.Source {
		t.Errorf("событие файла %+v", f)
	}
	if m := r.Events[2]; m.Source != (jsonSource{File: -1, LAN: "A+B"}) || m.Frame != (jsonSource{File: 1, LAN: "B"}) ||
		m.Message != "отсчёт smpCnt 17 только в LAN B, нет в LAN A" {
		t.Errorf("событие объединённого потока %+v", m)
	}
	if !strings.Contains(buf.String(), "\"events\": [\n{") {
		t.Errorf("события не по строке:\n%s", buf.String())
	}
}
