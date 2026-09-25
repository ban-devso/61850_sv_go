package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Разбор JSON отчёта — только поля, которые проверяет CLI; схему
// целиком проверяют тесты internal/report.

type jsonSource struct {
	File int    `json:"file"`
	LAN  string `json:"lan"`
}

type jsonResult struct {
	SchemaVersion string `json:"schema_version"`
	Tool          struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"tool"`
	Run struct {
		AnalyzedAt string `json:"analyzed_at"`
		DurationNs int64  `json:"duration_ns"`
		TimeZone   struct {
			Name   string `json:"name"`
			Abbrev string `json:"abbrev"`
			Offset string `json:"offset"`
		} `json:"timezone"`
	} `json:"run"`
	Files []struct {
		Name     string `json:"name"`
		Path     string `json:"path"`
		Size     int64  `json:"size"`
		Frames   uint64 `json:"frames"`
		SVFrames uint64 `json:"sv_frames"`
		First    string `json:"first"`
	} `json:"files"`
	Streams  []jsonStreamIn    `json:"streams"`
	Counts   map[string]uint64 `json:"counts"`
	Overflow bool              `json:"overflow"`
	Events   []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Start   string `json:"start"`
	} `json:"events"`
}

type jsonStreamIn struct {
	SvID         string     `json:"svid"`
	Src          string     `json:"src"`
	Dst          string     `json:"dst"`
	APPID        string     `json:"appid"`
	VLANID       *uint16    `json:"vlan_id"`
	VLANPriority *int       `json:"vlan_priority"`
	Source       jsonSource `json:"source"`
	Frames       uint64     `json:"frames"`
	ASDUs        uint64     `json:"asdus"`
	NoASDU       int        `json:"noasdu"`
	Rate         int        `json:"rate"`
	RateBy       string     `json:"rate_by"`
	RateFlags    []string   `json:"rate_flags"`
	First        string     `json:"first"`
	FirstTS      int64      `json:"first_ts"`
	SmpCnt0      struct {
		Count   uint64  `json:"count"`
		FirstTS int64   `json:"first_ts"`
		Times   []int64 `json:"times_ns"`
	} `json:"smpcnt0"`
	Counter struct {
		Tags string `json:"tags"`
	} `json:"counter"`
	PRP struct {
		LANs string `json:"lans"`
	} `json:"prp"`
}

func parseResult(t *testing.T, data []byte) jsonResult {
	t.Helper()
	var r jsonResult
	if err := json.Unmarshal(data, &r); err != nil {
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

// analyzePause пишет eth0 с потоком AMU9: секундная пауза публикации
// с кадра 5000 (PUBLISHER_PAUSE) [05, 11.3].
func analyzePause(t *testing.T) string {
	t.Helper()
	c := svtest.StreamLE("AMU9", 12000)
	c.StartSmpCnt = 3900
	pkts := svtest.Generate(c, svtest.Defect{Kind: svtest.DefectPause, At: 5000, Dur: time.Second})
	return svtest.TempPcap(t, "eth0.pcap", svtest.FilterLan(pkts, svtest.LanA))
}

func runAnalyzeCmd(t *testing.T, ctx context.Context, args ...string) (out, errOut string, err error) {
	t.Helper()
	var o, e bytes.Buffer
	err = run(ctx, append([]string{"analyze"}, args...), &o, &e)
	return o.String(), e.String(), err
}

func TestAnalyzeOneFile(t *testing.T) {
	eth0, _ := analyzePair(t)
	out, errOut, err := runAnalyzeCmd(t, t.Context(), eth0, "--tz", "UTC")
	if err != nil {
		t.Fatalf("%v; stderr: %s", err, errOut)
	}
	r := parseResult(t, []byte(out))
	if r.SchemaVersion != "1" || r.Run.TimeZone.Name != "UTC" || r.Run.DurationNs <= 0 {
		t.Errorf("шапка %+v, запуск %+v", r.SchemaVersion, r.Run)
	}
	if r.Tool.Name != "svanalyzer" || r.Tool.Version != version || len(r.Files) != 1 ||
		r.Files[0].Name != "eth0.pcap" || r.Files[0].Path != eth0 ||
		r.Files[0].Frames != 16000 || r.Files[0].SVFrames != 16000 {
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
		s.Source != (jsonSource{File: 0, LAN: "A"}) || s.Counter.Tags != "80 82 83 85 87" || s.PRP.LANs != "A" {
		t.Errorf("идентификация %+v", s)
	}
	// smpCnt с 3900: нули — кадры 100 и 4100.
	if s.VLANPriority == nil || *s.VLANPriority != 4 || s.SmpCnt0.Count != 2 || len(s.SmpCnt0.Times) != 2 ||
		s.SmpCnt0.FirstTS != svtest.Epoch+1000*int64(time.Millisecond) {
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
	for _, want := range []string{
		"analyze завершён", "streams=2", "frames=16000", "peak_rss_mb=", "frames_per_s=", `timezone="UTC (UTC+00:00)"`,
	} {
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

// TestAnalyzeTZ: --tz задаёт пояс времён JSON и текстов событий.
func TestAnalyzeTZ(t *testing.T) {
	eth0 := analyzePause(t)
	local, err := loadLocation("Local")
	if err != nil {
		t.Fatal(err)
	}
	first := time.Unix(0, svtest.Epoch+975*int64(time.Millisecond))
	tests := []struct {
		name  string
		args  []string
		zone  string
		first string
	}{
		{"UTC", []string{"--tz", "UTC"}, "UTC", "2022-11-01T00:00:00.975000Z"},
		{"utc строчными", []string{"--tz", "utc"}, "UTC", "2022-11-01T00:00:00.975000Z"},
		{"Europe/Moscow", []string{"--tz", "Europe/Moscow"}, "Europe/Moscow", "2022-11-01T03:00:00.975000+03:00"},
		{"Asia/Kolkata", []string{"--tz=Asia/Kolkata"}, "Asia/Kolkata", "2022-11-01T05:30:00.975000+05:30"},
		{"по умолчанию — локальный", nil, local.String(), first.In(local).Format("2006-01-02T15:04:05.000000Z07:00")},
		{"Local", []string{"--tz", "Local"}, local.String(), first.In(local).Format("2006-01-02T15:04:05.000000Z07:00")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, err := runAnalyzeCmd(t, t.Context(), append([]string{eth0}, tt.args...)...)
			if err != nil {
				t.Fatalf("%v; stderr: %s", err, errOut)
			}
			r := parseResult(t, []byte(out))
			if r.Run.TimeZone.Name != tt.zone || r.Files[0].First != tt.first || r.Streams[0].First != tt.first {
				t.Errorf("пояс %+v, первый кадр %s / %s, ожидается %s", r.Run.TimeZone, r.Files[0].First,
					r.Streams[0].First, tt.first)
			}
			if !strings.HasSuffix(r.Run.AnalyzedAt, r.Run.TimeZone.Offset) && r.Run.TimeZone.Offset != "+00:00" {
				t.Errorf("время анализа %s не в поясе %+v", r.Run.AnalyzedAt, r.Run.TimeZone)
			}
		})
	}
}

// TestAnalyzeCSV: --csv пишет события в CSV (BOM, «;», время в поясе --tz).
func TestAnalyzeCSV(t *testing.T) {
	eth0 := analyzePause(t)
	csvPath := filepath.Join(t.TempDir(), "events.csv")
	out, errOut, err := runAnalyzeCmd(t, t.Context(), eth0, "--csv", csvPath, "--tz", "Europe/Moscow")
	if err != nil {
		t.Fatalf("%v; stderr: %s", err, errOut)
	}
	if !strings.HasPrefix(out, "{") {
		t.Errorf("JSON в stdout при --csv: %.100q", out)
	}
	data, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("\xEF\xBB\xBF")) {
		t.Fatal("нет BOM")
	}
	cr := csv.NewReader(bytes.NewReader(data[3:]))
	cr.Comma = ';'
	recs, err := cr.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) < 2 || recs[0][7] != "Начало (MSK)" {
		t.Fatalf("CSV %q", recs)
	}
	var pause []string
	for _, rec := range recs[1:] {
		if rec[1] == "PUBLISHER_PAUSE" {
			pause = rec
		}
	}
	// Кадр 5000 после паузы: 3,225 с от границы секунды, МСК = UTC+3.
	if pause == nil || pause[3] != "AMU9" || pause[6] != "A" || pause[8] != "2022-11-01 03:00:03.225000 MSK" {
		t.Errorf("пауза %q", pause)
	}
}

// TestAnalyzeXLSX: --xlsx пишет отчёт рядом с первым дампом под именем
// legacy, --xlsx-path — по явному пути; путь — в журнале.
func TestAnalyzeXLSX(t *testing.T) {
	eth0, eth1 := analyzePair(t)
	jsonPath := filepath.Join(t.TempDir(), "o.json")
	explicit := filepath.Join(t.TempDir(), "отчёт.xlsx")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"рядом с дампом", []string{"--xlsx"}, filepath.Join(filepath.Dir(eth0), "61850_9_2_pcap_eth0.xlsx")},
		{"явный путь", []string{"--xlsx-path", explicit}, explicit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{eth0, eth1, "--json", jsonPath, "--tz", "Europe/Moscow"}, tt.args...)
			_, errOut, err := runAnalyzeCmd(t, t.Context(), args...)
			if err != nil {
				t.Fatalf("%v; stderr: %s", err, errOut)
			}
			if !strings.Contains(errOut, "xlsx записан") || !strings.Contains(errOut, tt.want) {
				t.Errorf("нет пути %s в журнале: %s", tt.want, errOut)
			}
			f, err := excelize.OpenFile(tt.want)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if got := strings.Join(f.GetSheetList(), ","); got != "Потоки,Ошибки,Предупреждения,Информация" {
				t.Errorf("листы %s", got)
			}
			rows, err := f.GetRows("Потоки")
			if err != nil || len(rows) < 2 || !strings.Contains(strings.Join(rows[2], ""), "Europe/Moscow") {
				t.Errorf("лист «Потоки»: %q, %v", rows, err)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(explicit), "61850_9_2_pcap_eth0.xlsx")); err == nil {
		t.Error("xlsx по явному пути записан и рядом с дампом")
	}
}

func TestXLSXPath(t *testing.T) {
	tests := []struct{ dump, want string }{
		{"/d/eth0_dump_01_48_22_01-11-2022.pcap", "/d/61850_9_2_pcap_eth0_dump_01_48_22_01-11-2022.xlsx"},
		{"dump (1).pcapng", "61850_9_2_pcap_dump (1).xlsx"},
		{"/d/xun", "/d/61850_9_2_pcap_xun.xlsx"},
	}
	for _, tt := range tests {
		if got := defaultXLSXPath(tt.dump); got != filepath.FromSlash(tt.want) {
			t.Errorf("%s: %s, ожидается %s", tt.dump, got, tt.want)
		}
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
		{
			"CSV в несуществующий каталог",
			[]string{eth0, "--json", filepath.Join(dir, "o.json"), "--csv", filepath.Join(dir, "нет", "e.csv")},
			"запись CSV",
		},
		{
			"xlsx в несуществующий каталог",
			[]string{eth0, "--json", filepath.Join(dir, "o.json"), "--xlsx-path", filepath.Join(dir, "нет", "r.xlsx")},
			"запись xlsx",
		},
		{"неизвестный пояс", []string{eth0, "--tz", "Mars/Olympus"}, `неизвестный часовой пояс "Mars/Olympus"`},
		{"пояс смещением", []string{eth0, "--tz", "+03:00"}, "неизвестный часовой пояс"},
		{"пояс без значения", []string{eth0, "--tz"}, "flag needs an argument"},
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
	if err != nil || out != "" {
		t.Errorf("err %v, stdout %q", err, out)
	}
	for _, flag := range []string{"-json", "-csv", "-xlsx", "-xlsx-path", "-tz", "-config"} {
		if !strings.Contains(errOut, flag) {
			t.Errorf("справка без %s: %s", flag, errOut)
		}
	}
}

// TestLoadLocation: Local — пояс машины (под именем IANA, если известно),
// UTC и имена IANA — как есть.
func TestLoadLocation(t *testing.T) {
	ts := time.Date(2022, 11, 1, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"", "Local", "local"} {
		loc, err := loadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		_, off := ts.In(loc).Zone()
		if _, want := ts.In(time.Local).Zone(); off != want {
			t.Errorf("%q: смещение %d, у time.Local %d", name, off, want)
		}
	}
	if loc, err := loadLocation("UTC"); err != nil || loc != time.UTC {
		t.Errorf("UTC: %v, %v", loc, err)
	}
	if loc, err := loadLocation("Europe/Moscow"); err != nil || loc.String() != "Europe/Moscow" {
		t.Errorf("Europe/Moscow: %v, %v", loc, err)
	}
}
