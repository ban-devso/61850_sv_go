package web

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// Таймауты HTTP-сервера. Общих таймаутов чтения и записи нет: загрузка
// дампа и SSE длятся сколько угодно.
const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	shutdownTimeout   = 5 * time.Second
)

// Config — настройки сервера.
type Config struct {
	// Analysis — пороги анализа (serve --config).
	Analysis analysis.Config
	// Location — пояс времён отчётов (serve --tz); nil — локальный.
	Location *time.Location
	// Version — версия инструмента в отчётах.
	Version string
	// Vendor — производитель по MAC (internal/oui); nil — не известен.
	Vendor func(mac [6]byte) string
	// MaxRunning — одновременных анализов; 0 — GOMAXPROCS.
	MaxRunning int
	// TempDir — каталог временных копий загружаемых файлов
	// (svanalyzer-<pid>-…, tempcopy.go); "" — os.TempDir.
	TempDir string
	// NoTempCopy — не сохранять копию загрузки (serve --no-temp-copy):
	// без неё у загрузки нет детального ряда, осциллограммы и фрагмента
	// pcap; при count > 1 первые части всё равно пишутся во временные
	// файлы и удаляются после анализа.
	NoTempCopy bool
	// DevOrigins — дополнительные разрешённые Origin для запросов не GET
	// (сервер разработки Vite, task web-dev).
	DevOrigins []string
	// Log — журнал; nil — slog.Default.
	Log *slog.Logger
}

// Server — локальный web-интерфейс: HTTP API анализов [06] и SPA.
type Server struct {
	cfg Config
	log *slog.Logger
	reg *registry
	mux *http.ServeMux
	sem chan struct{}
	// spa — файлы фронтенда (встроенная сборка dist).
	spa fs.FS

	// ctx — контекст анализов и SSE, отменяется Close.
	ctx    context.Context //nolint:containedctx // общий контекст анализов и SSE сервера
	cancel context.CancelFunc

	// hosts — допустимые значения Host и Origin (AllowAddr).
	hosts atomic.Pointer[allowed]

	// temps — анализы с временной копией загрузки (удаляются в Close).
	tempMu sync.Mutex
	temps  map[*entry]struct{}
}

// allowed — допустимые Host и Origin.
type allowed struct {
	hosts   map[string]bool
	origins map[string]bool
}

// New создаёт сервер. Запросы принимаются после AllowAddr.
func New(cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.MaxRunning <= 0 {
		cfg.MaxRunning = runtime.GOMAXPROCS(0)
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:    cfg,
		log:    cfg.Log,
		reg:    newRegistry(),
		mux:    http.NewServeMux(),
		sem:    make(chan struct{}, cfg.MaxRunning),
		spa:    spaFS(),
		ctx:    ctx,
		cancel: cancel,
		temps:  make(map[*entry]struct{}),
	}
	if !cfg.NoTempCopy {
		s.sweepTemps()
	}
	s.routes()
	return s
}

// routes регистрирует обработчики [06].
func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /api/version", s.handleVersion)
	m.HandleFunc("GET /api/analyses", s.handleList)
	m.HandleFunc("POST /api/analyses", s.handleUpload)
	m.HandleFunc("POST /api/analyses/local", s.handleLocal)
	m.HandleFunc("GET /api/analyses/{id}", s.handleGet)
	m.HandleFunc("DELETE /api/analyses/{id}", s.handleDelete)
	m.HandleFunc("POST /api/analyses/{id}/cancel", s.handleCancel)
	m.HandleFunc("GET /api/analyses/{id}/events", s.handleEvents)
	m.HandleFunc("GET /api/analyses/{id}/streams", s.handleStreams)
	m.HandleFunc("GET /api/analyses/{id}/issues", s.handleIssues)
	m.HandleFunc("GET /api/analyses/{id}/series", s.handleSeries)
	m.HandleFunc("GET /api/analyses/{id}/timeline", s.handleTimeline)
	m.HandleFunc("GET /api/analyses/{id}/waveform", s.handleWaveform)
	m.HandleFunc("GET /api/analyses/{id}/rms", s.handleRMS)
	m.HandleFunc("GET /api/analyses/{id}/phasors", s.handlePhasors)
	m.HandleFunc("GET /api/analyses/{id}/compare", s.handleCompare)
	m.HandleFunc("GET /api/analyses/{id}/pcap", s.handlePcap)
	m.HandleFunc("GET /api/analyses/{id}/export.xlsx", s.handleExport)
	m.HandleFunc("GET /api/analyses/{id}/export.json", s.handleExport)
	m.HandleFunc("GET /api/analyses/{id}/export.csv", s.handleExport)
	m.HandleFunc("POST /api/analyses/{id}/save", s.handleSave)
	m.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "нет такого метода API")
	})
	m.HandleFunc("/", s.handleSPA)
}

// Listen открывает порт только на петлевом адресе: host — 127.0.0.1, ::1
// или localhost (слушается 127.0.0.1); иначе ошибка.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("адрес %q: %w", addr, err)
	}
	switch host {
	case "localhost":
		host = "127.0.0.1"
	case "127.0.0.1", "::1":
	default:
		return nil, fmt.Errorf("адрес %q не localhost: сервер слушает только 127.0.0.1 или [::1]", addr)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("открытие порта: %w", err)
	}
	return ln, nil
}

// AllowAddr задаёт порт, по которому проверяются Host и Origin (защита от
// DNS rebinding): допустимы 127.0.0.1:порт, localhost:порт и [::1]:порт.
func (s *Server) AllowAddr(addr net.Addr) {
	port := 0
	if ta, ok := addr.(*net.TCPAddr); ok {
		port = ta.Port
	}
	p := strconv.Itoa(port)
	a := &allowed{hosts: map[string]bool{}, origins: map[string]bool{}}
	for _, h := range []string{"127.0.0.1:" + p, "localhost:" + p, "[::1]:" + p} {
		a.hosts[h] = true
		a.origins["http://"+h] = true
	}
	for _, o := range s.cfg.DevOrigins {
		a.origins[o] = true
	}
	s.hosts.Store(a)
}

// Handler возвращает обработчик с проверкой Host и Origin.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := s.hosts.Load()
		if a == nil || !a.hosts[r.Host] {
			writeError(w, http.StatusForbidden, "недопустимый заголовок Host: сервер доступен только по localhost")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if o := r.Header.Get("Origin"); o != "" && !a.origins[o] {
				writeError(w, http.StatusForbidden, "запрос с чужого Origin отклонён")
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

// Serve принимает соединения ln до отмены ctx, затем завершает работу:
// отменяет анализы и SSE и ждёт обработчики не дольше shutdownTimeout.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.AllowAddr(ln.Addr())
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		s.Close()
		return fmt.Errorf("сервер: %w", err)
	case <-ctx.Done():
	}
	s.log.Info("остановка сервера")
	s.Close()
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := srv.Shutdown(sctx) //nolint:contextcheck // ctx уже отменён: для остановки нужен новый
	if serr := <-errc; !errors.Is(serr, http.ErrServerClosed) {
		err = errors.Join(err, serr)
	}
	if err != nil {
		return fmt.Errorf("остановка сервера: %w", err)
	}
	return nil
}

// Close отменяет идущие анализы и открытые SSE и удаляет временные копии
// загрузок.
func (s *Server) Close() {
	s.cancel()
	s.dropTemps()
}
