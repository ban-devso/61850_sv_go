package web

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// dist — сборка фронтенда (task web-build пишет web/ → internal/web/dist).
// В git лежит только dist/.gitkeep: без сборки отдаётся stubPage.
//
//go:embed all:dist
var dist embed.FS

// Типы файлов SPA: явная таблица, а не mime.TypeByExtension — результат
// не зависит от системной базы типов (на Windows .js бывает text/plain).
var spaTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".map":   "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".webp":  "image/webp",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".txt":   "text/plain; charset=utf-8",
	".wasm":  "application/wasm",
}

// Кэш: index.html и файлы без хэша — с проверкой при каждом запросе,
// ассеты Vite (assets/, имена с хэшем) — надолго.
const (
	cacheNone      = "no-cache"
	cacheImmutable = "public, max-age=31536000, immutable"
)

// stubPage — страница без собранного фронтенда.
const stubPage = `<!doctype html>
<html lang="ru">
<head><meta charset="utf-8"><title>svanalyzer</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:40em;margin:3em auto;padding:0 1em}
code{background:#8882;padding:0 .3em;border-radius:3px}</style></head>
<body>
<h1>svanalyzer</h1>
<p>Интерфейс не собран: выполните <code>task web-build</code> и пересоберите
<code>svanalyzer</code>.</p>
<p>HTTP API работает (docs/06-web-api.md):</p>
<ul>
<li><a href="/api/analyses">GET /api/analyses</a> — список анализов;</li>
<li><code>POST /api/analyses/local</code> с телом <code>{"paths": ["/путь/eth0.pcap"]}</code> — анализ файлов с диска;</li>
<li><code>POST /api/analyses</code> — загрузка файлов (multipart, поле <code>files</code>).</li>
</ul>
</body>
</html>
`

// spaFS — корень сборки.
func spaFS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // каталог встроен: ошибка невозможна
	}
	return sub
}

// handleSPA отдаёт файлы сборки; неизвестные пути вне /api/ — index.html
// (history-режим), без сборки — stubPage.
func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "метод не поддерживается")
		return
	}
	root := s.spa
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name != "" && name != "index.html" && !strings.HasPrefix(path.Base(name), ".") {
		if b, err := fs.ReadFile(root, name); err == nil {
			cache := cacheNone
			if strings.HasPrefix(name, "assets/") {
				cache = cacheImmutable
			}
			serveBytes(w, r, name, b, cache)
			return
		}
		if strings.HasPrefix(name, "assets/") {
			http.NotFound(w, r)
			return
		}
	}
	b, err := fs.ReadFile(root, "index.html")
	if err != nil {
		b = []byte(stubPage)
	}
	serveBytes(w, r, "index.html", b, cacheNone)
}

// serveBytes отдаёт файл с типом по расширению и заголовком кэша.
func serveBytes(w http.ResponseWriter, r *http.Request, name string, b []byte, cache string) {
	h := w.Header()
	ct, ok := spaTypes[path.Ext(name)]
	if !ok {
		ct = "application/octet-stream"
	}
	h.Set("Content-Type", ct)
	h.Set("Cache-Control", cache)
	h.Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
}
