package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// streamsResp — ответ streams.
type streamsResp struct {
	TimeZone struct {
		Name string `json:"name"`
	} `json:"timezone"`
	Streams []struct {
		Index  int    `json:"index"`
		SvID   string `json:"svid"`
		Source struct {
			File int    `json:"file"`
			LAN  string `json:"lan"`
		} `json:"source"`
	} `json:"streams"`
}

// seriesResp — ответ series.
type seriesResp struct {
	Stream  int        `json:"stream"`
	Metric  string     `json:"metric"`
	LevelNs int64      `json:"level_ns"`
	From    int64      `json:"from"`
	To      int64      `json:"to"`
	X       []int64    `json:"x"`
	Min     []*float64 `json:"min"`
	Max     []*float64 `json:"max"`
	Sync    []*int     `json:"sync"`
	LanA    []*int     `json:"lan_a"`
	LanB    []*int     `json:"lan_b"`
	Quality []*int     `json:"quality"`
	Frame   []uint64   `json:"frame"`
}

// streamIndex — индекс потока svID с LAN lan.
func streamIndex(t *testing.T, sr *streamsResp, svID, lan string) int {
	t.Helper()
	for _, s := range sr.Streams {
		if s.SvID == svID && s.Source.LAN == lan {
			return s.Index
		}
	}
	t.Fatalf("нет потока %s LAN %s", svID, lan)
	return -1
}

// maxOf — наибольшее значение ряда.
func maxOf(v []*float64) float64 {
	m := 0.0
	for _, p := range v {
		if p != nil {
			m = max(m, *p)
		}
	}
	return m
}

// TestUploadSingle — загрузка без временной копии (serve --no-temp-copy):
// детального ряда нет.
func TestUploadSingle(t *testing.T) {
	ts := newTestServer(t, func(c *Config) { c.NoTempCopy = true })
	eth0, _ := pairFiles(t)
	id := ts.upload("", namedFile{"eth0.pcap", eth0})

	sum := ts.wait(id)
	if sum.State != stateDone || sum.Source != sourceUpload || sum.Detail || sum.Report == nil {
		t.Fatalf("сводка %+v", sum)
	}
	if sum.Report.StreamsTotal != 2 || sum.Report.EventsTotal == 0 || sum.Report.SchemaVersion != "1" {
		t.Fatalf("отчёт: %+v", sum.Report)
	}
	if sum.Progress.Stage != stageDone || sum.Progress.Frames != 16000 || sum.Progress.Bytes == 0 {
		t.Fatalf("прогресс %+v", sum.Progress)
	}
	if sum.Report.Files[0].Size != int64(len(eth0)) {
		t.Fatalf("размер файла %d, ожидался %d", sum.Report.Files[0].Size, len(eth0))
	}

	var list []listItemJSON
	ts.getJSON("/api/analyses", http.StatusOK, &list)
	if len(list) != 1 || list[0].ID != id || list[0].Files[0] != "eth0.pcap" {
		t.Fatalf("список %+v", list)
	}

	var sr streamsResp
	ts.getJSON("/api/analyses/"+id+"/streams", http.StatusOK, &sr)
	if sr.TimeZone.Name != "UTC" || len(sr.Streams) != 2 {
		t.Fatalf("потоки %+v", sr)
	}
	s9 := streamIndex(t, &sr, "AMU9", "A")

	// Загрузка без копии: детального ряда нет, даже на узком интервале.
	var ser seriesResp
	ts.getJSON("/api/analyses/"+id+"/series?stream="+itoa(s9)+"&metric=dt", http.StatusOK, &ser)
	if ser.LevelNs != 10e6 || maxOf(ser.Max) < 1e6 {
		t.Fatalf("ряд dt: шаг %d, max %v", ser.LevelNs, maxOf(ser.Max))
	}
	path := "/api/analyses/" + id + "/series?stream=" + itoa(s9) + "&metric=dt&from=" + i64(ser.From) +
		"&to=" + i64(ser.From+1e6)
	ts.getJSON(path, http.StatusOK, &ser)
	if ser.LevelNs != 1e6 {
		t.Fatalf("загрузка: уровень %d, ожидался 1 мс", ser.LevelNs)
	}

	// Сохранение рядом с дампом — только для local.
	if code, _ := ts.do(http.MethodPost, "/api/analyses/"+id+"/save", nil); code != http.StatusConflict {
		t.Fatalf("save для загрузки: код %d", code)
	}
}

func TestUploadPair(t *testing.T) {
	tmp := t.TempDir()
	ts := newTestServer(t, func(c *Config) { c.TempDir, c.NoTempCopy = tmp, true })
	eth0, eth1 := pairFiles(t)
	id := ts.upload("?count=2", namedFile{"eth0.pcap", eth0}, namedFile{"eth1.pcap", eth1})
	sum := ts.wait(id)
	if sum.Report.StreamsTotal != 6 || len(sum.Files) != 2 || sum.Name != "eth0.pcap, eth1.pcap" {
		t.Fatalf("пара: потоков %d, файлы %v, имя %q", sum.Report.StreamsTotal, sum.Files, sum.Name)
	}
	if sum.Report.Files[1].Size != int64(len(eth1)) || sum.Report.Files[0].Size != int64(len(eth0)) {
		t.Fatalf("размеры %d %d", sum.Report.Files[0].Size, sum.Report.Files[1].Size)
	}
	left, err := os.ReadDir(tmp)
	if err != nil || len(left) != 0 {
		t.Fatalf("временные файлы не удалены: %v %v", left, err)
	}
	var sr streamsResp
	ts.getJSON("/api/analyses/"+id+"/streams", http.StatusOK, &sr)
	ab := streamIndex(t, &sr, "AMU1", "A+B")
	var ser seriesResp
	ts.getJSON("/api/analyses/"+id+"/series?stream="+itoa(ab)+"&metric=state", http.StatusOK, &ser)
	if len(ser.Sync) == 0 || ser.Min != nil || *ser.LanA[0] != 1 || *ser.LanB[0] != 1 || *ser.Sync[0] != 1 {
		t.Fatalf("state объединённого: %+v", ser)
	}
	if len(ser.Quality) != len(ser.X) || ser.Quality[0] == nil || *ser.Quality[0] != 0 {
		t.Fatalf("quality объединённого: %v", ser.Quality)
	}
}

func TestUploadErrors(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := pairFiles(t)

	t.Run("count больше файлов", func(t *testing.T) {
		body, ctype := multipartBody(t, namedFile{"eth0.pcap", eth0})
		code, b := ts.do(http.MethodPost, "/api/analyses?count=2", bytes.NewReader(body), "Content-Type", ctype)
		if code != http.StatusCreated {
			t.Fatalf("код %d: %s", code, b)
		}
		var c createdJSON
		_ = json.Unmarshal(b, &c)
		msgs := ts.readSSE(t.Context(), c.ID)
		last := msgs[len(msgs)-1]
		if last.event != "error" || !strings.Contains(last.data, "ожидалось файлов: 2") {
			t.Fatalf("событие %+v", last)
		}
		var sum summaryJSON
		ts.getJSON("/api/analyses/"+c.ID, http.StatusOK, &sum)
		if sum.State != stateFailed || sum.Error == "" {
			t.Fatalf("сводка %+v", sum)
		}
	})
	t.Run("файлов больше count", func(t *testing.T) {
		id := ts.upload("", namedFile{"eth0.pcap", eth0}, namedFile{"eth1.pcap", eth0})
		msgs := ts.readSSE(t.Context(), id)
		if last := msgs[len(msgs)-1]; last.event != "error" || !strings.Contains(last.data, "count = 1") {
			t.Fatalf("событие %+v", last)
		}
	})
	t.Run("не дамп", func(t *testing.T) {
		id := ts.upload("", namedFile{"x.txt", []byte("это не pcap, а текст")})
		msgs := ts.readSSE(t.Context(), id)
		if last := msgs[len(msgs)-1]; last.event != "error" || !strings.Contains(last.data, "magic") {
			t.Fatalf("событие %+v", last)
		}
	})
	for _, tc := range []struct {
		name, query, ctype string
		body               string
	}{
		{name: "не multipart", ctype: "application/json", body: "{}"},
		{name: "без файла", ctype: "multipart/form-data; boundary=x", body: "--x--\r\n"},
		{name: "плохой count", query: "?count=0", ctype: "multipart/form-data; boundary=x", body: "--x--\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, b := ts.do(http.MethodPost, "/api/analyses"+tc.query, strings.NewReader(tc.body), "Content-Type", tc.ctype)
			if code != http.StatusBadRequest || !strings.Contains(string(b), `"error"`) {
				t.Fatalf("код %d: %s", code, b)
			}
		})
	}
}

// stalledUpload начинает загрузку, тело которой не приходит до close:
// ответ 201 приходит сразу после заголовков первой части.
func stalledUpload(t *testing.T, ts *testServer, data []byte) (id string, finish func()) {
	t.Helper()
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.url+"/api/analyses", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	respc := make(chan *http.Response, 1)
	errc := make(chan error, 1)
	go func() {
		resp, err := ts.ts.Client().Do(req) //nolint:bodyclose // тело закрывают finish и Cleanup
		if err != nil {
			errc <- err
			return
		}
		respc <- resp
	}()
	part, err := mw.CreateFormFile(formFiles, "eth0.pcap")
	if err != nil {
		t.Fatal(err)
	}
	// Заголовок pcap и часть кадров; остальное — в finish.
	half := len(data) / 3
	if _, err := part.Write(data[:half]); err != nil {
		t.Fatal(err)
	}
	var resp *http.Response
	select {
	case resp = <-respc:
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("нет ответа 201 до конца загрузки")
	}
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("код %d: %s", resp.StatusCode, b)
	}
	// Тело ответа закончится вместе с анализом: читается первая строка
	// {"id": …}, соединение держится до конца загрузки.
	var c createdJSON
	if err := json.NewDecoder(resp.Body).Decode(&c); err != nil {
		t.Fatal(err)
	}
	finish = func() {
		if _, err := part.Write(data[half:]); err != nil {
			t.Error(err)
		}
		_ = mw.Close()
		_ = pw.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	t.Cleanup(func() {
		_ = pw.CloseWithError(errors.New("обрыв"))
		_ = resp.Body.Close()
	})
	return c.ID, finish
}

func TestUploadEarlyResponse(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := pairFiles(t)
	id, finish := stalledUpload(t, ts, eth0)

	// Анализ идёт: результаты — 409, прогресс — байты уже прочитаны.
	var sum summaryJSON
	ts.getJSON("/api/analyses/"+id, http.StatusOK, &sum)
	if sum.State != stateRunning || sum.Report != nil {
		t.Fatalf("сводка до конца загрузки %+v", sum)
	}
	for _, p := range []string{"streams", "issues", "series?stream=0&metric=dt", "export.xlsx"} {
		if code, _ := ts.do(http.MethodGet, "/api/analyses/"+id+"/"+p, nil); code != http.StatusConflict {
			t.Fatalf("%s до завершения: код %d", p, code)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	msgc := make(chan []sseMsg, 1)
	go func() { msgc <- ts.readSSE(ctx, id) }()
	// Прогресс успевает уйти до конца загрузки (шаг SSE 100 мс).
	timer := time.NewTimer(3 * sseProgressEvery)
	<-timer.C
	finish()
	msgs := <-msgc
	if len(msgs) < 2 || msgs[0].event != "progress" || msgs[len(msgs)-1].event != "done" {
		t.Fatalf("события SSE %+v", msgs)
	}
	for _, m := range msgs[:len(msgs)-1] {
		if m.event != "progress" {
			t.Fatalf("событие %s до done", m.event)
		}
	}
	var p progressJSON
	if err := json.Unmarshal([]byte(msgs[0].data), &p); err != nil || p.Bytes == 0 {
		t.Fatalf("первый progress %s: %v", msgs[0].data, err)
	}
}

func TestCancel(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := pairFiles(t)
	id, _ := stalledUpload(t, ts, eth0)

	msgc := make(chan []sseMsg, 1)
	go func() { msgc <- ts.readSSE(t.Context(), id) }()
	if code, b := ts.do(http.MethodPost, "/api/analyses/"+id+"/cancel", nil); code != http.StatusAccepted {
		t.Fatalf("cancel: код %d: %s", code, b)
	}
	msgs := <-msgc
	last := msgs[len(msgs)-1]
	if last.event != "error" || !strings.Contains(last.data, errCanceled) {
		t.Fatalf("SSE после отмены %+v", last)
	}
	var sum summaryJSON
	ts.getJSON("/api/analyses/"+id, http.StatusOK, &sum)
	if sum.State != stateCanceled || sum.Error != errCanceled {
		t.Fatalf("сводка %+v", sum)
	}
	// Повторное подключение к завершённому анализу сразу даёт error.
	msgs = ts.readSSE(t.Context(), id)
	if len(msgs) != 1 || msgs[0].event != "error" {
		t.Fatalf("SSE завершённого %+v", msgs)
	}

	if code, _ := ts.do(http.MethodDelete, "/api/analyses/"+id, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE: код %d", code)
	}
	ts.getJSON("/api/analyses/"+id, http.StatusNotFound, nil)
	if code, _ := ts.do(http.MethodDelete, "/api/analyses/"+id, nil); code != http.StatusNotFound {
		t.Fatalf("повторный DELETE: код %d", code)
	}
}

func TestDeleteRunning(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := pairFiles(t)
	id, _ := stalledUpload(t, ts, eth0)
	e := ts.s.reg.get(id)
	if code, _ := ts.do(http.MethodDelete, "/api/analyses/"+id, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE: код %d", code)
	}
	select {
	case <-e.done:
	case <-time.After(10 * time.Second):
		t.Fatal("анализ не остановлен после DELETE")
	}
	if st, _, _ := e.snapshot(); st != stateCanceled {
		t.Fatalf("состояние %s", st)
	}
}

func TestLocal(t *testing.T) {
	ts := newTestServer(t)
	eth0, eth1 := pairFiles(t)
	dir := t.TempDir()
	p0, p1 := filepath.Join(dir, "eth0_dump.pcap"), filepath.Join(dir, "eth1_dump.pcap")
	for p, b := range map[string][]byte{p0: eth0, p1: eth1} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	id := ts.local(p0, p1)
	sum := ts.wait(id)
	if sum.Source != sourceLocal || !sum.Detail || sum.Progress.TotalBytes != int64(len(eth0)+len(eth1)) ||
		sum.Progress.Bytes != sum.Progress.TotalBytes {
		t.Fatalf("сводка local %+v", sum)
	}
	var sr streamsResp
	ts.getJSON("/api/analyses/"+id+"/streams", http.StatusOK, &sr)
	s9 := streamIndex(t, &sr, "AMU9", "B")

	var ser seriesResp
	ts.getJSON("/api/analyses/"+id+"/series?stream="+itoa(s9)+"&metric=dt", http.StatusOK, &ser)
	var pause int64
	for i := range ser.X {
		if ser.Max[i] != nil && *ser.Max[i] > 1e6 {
			pause = ser.X[i]
		}
	}
	if ser.LevelNs != 10e6 || pause == 0 {
		t.Fatalf("пирамида: шаг %d, пауза %d", ser.LevelNs, pause)
	}
	// Корзина 10 мс паузы на 1000 точек — детальный ряд по кадрам eth1.
	path := "/api/analyses/" + id + "/series?stream=" + itoa(s9) + "&metric=dt&from=" + i64(pause) +
		"&to=" + i64(pause+10e6)
	ts.getJSON(path, http.StatusOK, &ser)
	if ser.LevelNs != 0 || len(ser.Frame) != len(ser.X) || len(ser.X) == 0 {
		t.Fatalf("детальный ряд: шаг %d, кадров %d", ser.LevelNs, len(ser.X))
	}
	found := false
	for i := range ser.X {
		if *ser.Min[i] > 1e6 && *ser.Min[i] == *ser.Max[i] && ser.Frame[i] > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("в детальном ряде нет кадра паузы: %v", ser.Min)
	}

	code, b := ts.do(http.MethodPost, "/api/analyses/"+id+"/save", nil)
	var saved struct {
		Path string `json:"path"`
	}
	if code != http.StatusOK || json.Unmarshal(b, &saved) != nil ||
		saved.Path != filepath.Join(dir, "61850_9_2_pcap_eth0_dump.json") {
		t.Fatalf("save: код %d: %s", code, b)
	}
	if data, err := os.ReadFile(saved.Path); err != nil || !json.Valid(data) {
		t.Fatalf("сохранённый JSON: %v", err)
	}

	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{name: "относительный путь", body: `{"paths":["eth0.pcap"]}`, want: "не абсолютный"},
		{name: "нет файла", body: `{"paths":["` + filepath.Join(dir, "нет.pcap") + `"]}`, want: "не найден"},
		{name: "каталог", body: `{"paths":["` + dir + `"]}`, want: "не обычный файл"},
		{name: "пусто", body: `{"paths":[]}`, want: "от 1 до"},
		{name: "не JSON", body: `paths`, want: "тело запроса"},
		{name: "не дамп", body: `{"paths":["` + saved.Path + `"]}`, want: "magic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, b := ts.do(http.MethodPost, "/api/analyses/local", strings.NewReader(tc.body))
			if code != http.StatusBadRequest || !strings.Contains(string(b), tc.want) {
				t.Fatalf("код %d: %s", code, b)
			}
		})
	}
}

func TestExport(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := pairFiles(t)
	id := ts.upload("", namedFile{"eth0_dump_01.pcap", eth0})
	ts.wait(id)
	for _, tc := range []struct {
		ext, ctype string
		magic      []byte
	}{
		{"xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", []byte("PK")},
		{"json", "application/json; charset=utf-8", []byte("{")},
		{"csv", "text/csv; charset=utf-8", []byte("\xEF\xBB\xBF")},
	} {
		t.Run(tc.ext, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.url+"/api/analyses/"+id+"/export."+tc.ext, nil)
			resp, err := ts.ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != tc.ctype || !bytes.HasPrefix(b, tc.magic) {
				t.Fatalf("код %d, тип %q, начало %q", resp.StatusCode, resp.Header.Get("Content-Type"), b[:min(len(b), 8)])
			}
			want := `attachment; filename=61850_9_2_pcap_eth0_dump_01.` + tc.ext
			if cd := resp.Header.Get("Content-Disposition"); cd != want {
				t.Fatalf("Content-Disposition %q", cd)
			}
		})
	}
}

func TestVersion(t *testing.T) {
	ts := newTestServer(t, func(c *Config) { c.Version = "v0.1.0" })
	code, b := ts.do(http.MethodGet, "/api/version", nil)
	if want := `{"name":"svanalyzer","version":"v0.1.0"}`; code != http.StatusOK ||
		strings.TrimSpace(string(b)) != want {
		t.Fatalf("код %d: %s", code, b)
	}
}

func TestNotFound(t *testing.T) {
	ts := newTestServer(t)
	for _, p := range []string{"/api/analyses/нет", "/api/analyses/x/streams", "/api/analyses/x/events", "/api/nothing"} {
		code, b := ts.do(http.MethodGet, p, nil)
		if code != http.StatusNotFound || !strings.Contains(string(b), `"error"`) {
			t.Fatalf("%s: код %d: %s", p, code, b)
		}
	}
}

func TestSecurity(t *testing.T) {
	ts := newTestServer(t, func(c *Config) { c.DevOrigins = []string{"http://localhost:5173"} })
	port := ts.ts.Listener.Addr().String()[len("127.0.0.1:"):]
	tests := []struct {
		name, method, host, origin string
		want                       int
	}{
		{name: "127.0.0.1", method: http.MethodGet, host: "127.0.0.1:" + port, want: http.StatusOK},
		{name: "localhost", method: http.MethodGet, host: "localhost:" + port, want: http.StatusOK},
		{name: "[::1]", method: http.MethodGet, host: "[::1]:" + port, want: http.StatusOK},
		{name: "чужой Host (DNS rebinding)", method: http.MethodGet, host: "evil.example:" + port, want: http.StatusForbidden},
		{name: "Host без порта", method: http.MethodGet, host: "localhost", want: http.StatusForbidden},
		{name: "другой порт", method: http.MethodGet, host: "localhost:1", want: http.StatusForbidden},
		{
			name: "POST с чужим Origin", method: http.MethodPost, host: "127.0.0.1:" + port,
			origin: "http://evil.example", want: http.StatusForbidden,
		},
		{
			name: "POST со своим Origin", method: http.MethodPost, host: "127.0.0.1:" + port,
			origin: "http://localhost:" + port, want: http.StatusBadRequest,
		},
		{
			name: "POST с Origin сервера разработки", method: http.MethodPost, host: "127.0.0.1:" + port,
			origin: "http://localhost:5173", want: http.StatusBadRequest,
		},
		{name: "POST без Origin (curl)", method: http.MethodPost, host: "127.0.0.1:" + port, want: http.StatusBadRequest},
		{
			name: "GET с чужим Origin", method: http.MethodGet, host: "127.0.0.1:" + port,
			origin: "http://evil.example", want: http.StatusOK,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := "/api/analyses"
			if tc.method == http.MethodPost {
				path += "/local"
			}
			req, _ := http.NewRequestWithContext(t.Context(), tc.method, ts.url+path, strings.NewReader("{}"))
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			resp, err := ts.ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("код %d, ожидался %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestListen(t *testing.T) {
	for _, tc := range []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:0", true},
		{"localhost:0", true},
		{"0.0.0.0:0", false},
		{":0", false},
		{"192.168.1.10:0", false},
		{"example.com:80", false},
		{"127.0.0.1", false},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			ln, err := Listen(t.Context(), tc.addr)
			if tc.ok != (err == nil) {
				t.Fatalf("ошибка %v", err)
			}
			if ln != nil {
				if !strings.HasPrefix(ln.Addr().String(), "127.0.0.1:") {
					t.Errorf("адрес %s", ln.Addr())
				}
				_ = ln.Close()
			}
		})
	}
}

func TestServeShutdown(t *testing.T) {
	s := New(Config{Log: nil})
	ln, err := Listen(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() { errc <- s.Serve(ctx, ln) }()

	// SSE к несуществующему анализу — 404; список — 200 через настоящий сервер.
	url := "http://" + ln.Addr().String()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"/api/analyses", nil)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("код %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("сервер не остановился")
	}
}

func TestSPA(t *testing.T) {
	ts := newTestServer(t)
	get := func(path string) (int, http.Header, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.url+path, nil)
		resp, err := ts.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}

	t.Run("заглушка без сборки", func(t *testing.T) {
		// встроенный dist зависит от task web-build: подменяем пустой сборкой
		ts.s.spa = fstest.MapFS{".gitkeep": {}}
		for _, p := range []string{"/", "/streams/3", "/.gitkeep"} {
			code, hdr, body := get(p)
			if code != http.StatusOK || !strings.Contains(body, "task web-build") ||
				hdr.Get("Content-Type") != "text/html; charset=utf-8" ||
				hdr.Get("Cache-Control") != cacheNone {
				t.Fatalf("%s: код %d, %q", p, code, body)
			}
		}
	})

	ts.s.spa = fstest.MapFS{
		"index.html":           {Data: []byte("<!doctype html><title>SPA</title>")},
		"assets/app-3f2a1c.js": {Data: []byte("console.log(1)")},
		"assets/app-3f2a1c.css": {
			Data: []byte("body{}"),
		},
		"favicon.svg": {Data: []byte("<svg/>")},
	}
	tests := []struct {
		path, ctype, cache, body string
		code                     int
	}{
		{"/", "text/html; charset=utf-8", cacheNone, "SPA", http.StatusOK},
		{"/index.html", "text/html; charset=utf-8", cacheNone, "SPA", http.StatusOK},
		{"/analyses/abc/streams", "text/html; charset=utf-8", cacheNone, "SPA", http.StatusOK},
		{"/assets/app-3f2a1c.js", "text/javascript; charset=utf-8", cacheImmutable, "console", http.StatusOK},
		{"/assets/app-3f2a1c.css", "text/css; charset=utf-8", cacheImmutable, "body", http.StatusOK},
		{"/favicon.svg", "image/svg+xml", cacheNone, "svg", http.StatusOK},
		{"/assets/missing.js", "", "", "", http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			code, hdr, body := get(tc.path)
			if code != tc.code {
				t.Fatalf("код %d", code)
			}
			if tc.code != http.StatusOK {
				return
			}
			if hdr.Get("Content-Type") != tc.ctype || hdr.Get("Cache-Control") != tc.cache ||
				!strings.Contains(body, tc.body) {
				t.Fatalf("тип %q, кэш %q, тело %q", hdr.Get("Content-Type"), hdr.Get("Cache-Control"), body)
			}
		})
	}
}

// TestProgressLimit — progress SSE не чаще 10 раз в секунду.
func TestProgressLimit(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := pairFiles(t)
	id, finish := stalledUpload(t, ts, eth0)
	start := time.Now()
	msgc := make(chan []sseMsg, 1)
	go func() { msgc <- ts.readSSE(t.Context(), id) }()
	timer := time.NewTimer(500 * time.Millisecond)
	<-timer.C
	finish()
	msgs := <-msgc
	elapsed := time.Since(start)
	n := len(msgs) - 1
	if limit := int(elapsed/sseProgressEvery) + 1; n > limit {
		t.Fatalf("progress %d за %v, больше %d", n, elapsed, limit)
	}
}

func itoa(i int) string { return i64(int64(i)) }

func i64(i int64) string {
	b, _ := json.Marshal(i)
	return string(b)
}
