package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"testing"
	"time"
)

// TestServe — serve печатает адрес в журнал, открывает браузер,
// отвечает по API и останавливается по отмене контекста.
func TestServe(t *testing.T) {
	pr, pw := io.Pipe()
	log := slog.New(slog.NewTextHandler(pw, nil))
	opened := make(chan string, 1)
	prev := openBrowser
	openBrowser = func(_ context.Context, url string) error {
		opened <- url
		return nil
	}
	t.Cleanup(func() { openBrowser = prev })

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- runServe(ctx, []string{"--addr", "localhost:0", "--tz", "UTC"}, io.Discard, log)
		_ = pw.Close()
	}()

	urlRe := regexp.MustCompile(`url=(http://127\.0\.0\.1:\d+/)`)
	sc := bufio.NewScanner(pr)
	var url string
	for sc.Scan() {
		if m := urlRe.FindStringSubmatch(sc.Text()); m != nil {
			url = m[1]
			break
		}
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	if url == "" {
		t.Fatalf("адрес не напечатан: %v", <-errc)
	}
	select {
	case u := <-opened:
		if u != url {
			t.Fatalf("браузер открыт на %s, ожидался %s", u, url)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("браузер не открыт")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"api/analyses", nil)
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
		t.Fatal("serve не остановился")
	}
}

// TestServeNoTempCopy — флаг --no-temp-copy (по умолчанию копия включена).
func TestServeNoTempCopy(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want bool
	}{{nil, false}, {[]string{"--no-temp-copy"}, true}} {
		opts, err := parseServeArgs(tt.args, io.Discard)
		if err != nil || opts.noTempCopy != tt.want {
			t.Errorf("%v: %v, %v", tt.args, opts.noTempCopy, err)
		}
	}
}
