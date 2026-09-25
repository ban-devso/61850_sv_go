package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Обвязка тестов: сервер на httptest, синтетические дампы svtest.

// testServer — сервер и его адрес.
type testServer struct {
	t   *testing.T
	s   *Server
	ts  *httptest.Server
	url string
}

// newTestServer запускает сервер на 127.0.0.1 со случайным портом.
func newTestServer(t *testing.T, mod ...func(*Config)) *testServer {
	t.Helper()
	cfg := Config{
		Analysis: analysis.DefaultConfig(),
		Location: time.UTC,
		Version:  "test",
		TempDir:  t.TempDir(),
		Log:      slog.New(slog.DiscardHandler),
	}
	for _, m := range mod {
		m(&cfg)
	}
	s := New(cfg)
	ts := httptest.NewServer(s.Handler())
	s.AllowAddr(ts.Listener.Addr())
	t.Cleanup(func() {
		s.Close()
		ts.Close()
	})
	return &testServer{t: t, s: s, ts: ts, url: ts.URL}
}

// do выполняет запрос и возвращает код и тело.
func (ts *testServer) do(method, path string, body io.Reader, hdr ...string) (int, []byte) {
	ts.t.Helper()
	req, err := http.NewRequestWithContext(ts.t.Context(), method, ts.url+path, body)
	if err != nil {
		ts.t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := ts.ts.Client().Do(req)
	if err != nil {
		ts.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		ts.t.Fatal(err)
	}
	return resp.StatusCode, b
}

// getJSON выполняет GET и разбирает ответ в v; код ответа должен быть want.
func (ts *testServer) getJSON(path string, want int, v any) {
	ts.t.Helper()
	code, b := ts.do(http.MethodGet, path, nil)
	if code != want {
		ts.t.Fatalf("GET %s: код %d, ожидался %d: %s", path, code, want, b)
	}
	if v != nil {
		if err := json.Unmarshal(b, v); err != nil {
			ts.t.Fatalf("GET %s: %v: %s", path, err, b)
		}
	}
}

// pcapBytes — pcap (мкс) кадров.
func pcapBytes(t *testing.T, pkts []svtest.Packet) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := svtest.WritePcap(&buf, pkts, svtest.PcapOptions{}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var (
	macA = svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xB8}
	mac9 = svtest.MAC{0x9C, 0xD3, 0x32, 0x00, 0xA6, 0xB9}
)

// pairFiles — пара eth0/eth1 (LAN A и B): AMU1 без дефектов и AMU9 с
// секундной паузой публикации с кадра 4000, 3 с по времени.
func pairFiles(t *testing.T) (eth0, eth1 []byte) {
	t.Helper()
	c1 := svtest.StreamLE("AMU1", 8000)
	c1.Src = macA
	c9 := svtest.StreamLE("AMU9", 8000)
	c9.Src = mac9
	c9.StartSmpCnt = 1000
	pkts := svtest.Mix(
		svtest.Generate(c1),
		svtest.Generate(c9, svtest.Defect{Kind: svtest.DefectPause, At: 4000, Dur: time.Second}),
	)
	a, b, _ := svtest.SplitPRP(pkts)
	return pcapBytes(t, a), pcapBytes(t, b)
}

// namedFile — файл загрузки.
type namedFile struct {
	name string
	data []byte
}

// multipartBody собирает multipart с файлами в поле files.
func multipartBody(t *testing.T, files ...namedFile) (body []byte, ctype string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("comment", "пропускается"); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		w, err := mw.CreateFormFile(formFiles, f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

// upload загружает файлы и возвращает id анализа.
func (ts *testServer) upload(query string, files ...namedFile) string {
	ts.t.Helper()
	body, ctype := multipartBody(ts.t, files...)
	code, b := ts.do(http.MethodPost, "/api/analyses"+query, bytes.NewReader(body), "Content-Type", ctype)
	if code != http.StatusCreated {
		ts.t.Fatalf("загрузка: код %d: %s", code, b)
	}
	var c createdJSON
	if err := json.Unmarshal(b, &c); err != nil || c.ID == "" {
		ts.t.Fatalf("ответ загрузки %s: %v", b, err)
	}
	return c.ID
}

// local запускает анализ файлов с диска и возвращает id.
func (ts *testServer) local(paths ...string) string {
	ts.t.Helper()
	b, _ := json.Marshal(localRequest{Paths: paths})
	code, resp := ts.do(http.MethodPost, "/api/analyses/local", bytes.NewReader(b), "Content-Type", "application/json")
	if code != http.StatusCreated {
		ts.t.Fatalf("local: код %d: %s", code, resp)
	}
	var c createdJSON
	if err := json.Unmarshal(resp, &c); err != nil {
		ts.t.Fatal(err)
	}
	return c.ID
}

// sseMsg — событие SSE.
type sseMsg struct {
	event string
	data  string
}

// readSSE читает события SSE до done или error (или до конца потока).
func (ts *testServer) readSSE(ctx context.Context, id string) []sseMsg {
	ts.t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.url+"/api/analyses/"+id+"/events", nil)
	if err != nil {
		ts.t.Fatal(err)
	}
	resp, err := ts.ts.Client().Do(req)
	if err != nil {
		ts.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		ts.t.Fatalf("Content-Type SSE %q", ct)
	}
	return parseSSE(resp.Body)
}

// parseSSE разбирает поток SSE до done или error.
func parseSSE(r io.Reader) []sseMsg {
	var (
		out []sseMsg
		cur sseMsg
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			cur.event = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		case line == "" && cur.event != "":
			out = append(out, cur)
			if cur.event == "done" || cur.event == "error" {
				return out
			}
			cur = sseMsg{}
		}
	}
	return out
}

// wait ждёт завершения анализа по SSE и возвращает сводку.
func (ts *testServer) wait(id string) summaryJSON {
	ts.t.Helper()
	ctx, cancel := context.WithTimeout(ts.t.Context(), 30*time.Second)
	defer cancel()
	msgs := ts.readSSE(ctx, id)
	if len(msgs) == 0 {
		ts.t.Fatal("нет событий SSE")
	}
	last := msgs[len(msgs)-1]
	if last.event != "done" {
		ts.t.Fatalf("последнее событие %s: %s", last.event, last.data)
	}
	var sum summaryJSON
	if err := json.Unmarshal([]byte(last.data), &sum); err != nil {
		ts.t.Fatal(err)
	}
	return sum
}
