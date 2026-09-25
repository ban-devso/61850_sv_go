package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"runtime"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/oui"
	"github.com/ban-devso/61850_sv_go/internal/web"
)

// serveOptions — флаги подкоманды serve.
type serveOptions struct {
	addr       string
	noBrowser  bool
	tz         string
	configPath string
	devOrigins stringList
	noTempCopy bool
}

// stringList — повторяемый строковый флаг.
type stringList []string

func (l *stringList) String() string { return fmt.Sprint([]string(*l)) }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// runServe выполняет `svanalyzer serve`: локальный web-интерфейс на
// 127.0.0.1 [PLAN 4.1], [06]. Работает до отмены ctx (Ctrl-C).
func runServe(ctx context.Context, args []string, errOut io.Writer, log *slog.Logger) error {
	opts, err := parseServeArgs(args, errOut)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	loc, err := loadLocation(opts.tz)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	cfg := analysis.DefaultConfig()
	if opts.configPath != "" {
		if cfg, err = analysis.LoadConfig(opts.configPath); err != nil {
			return fmt.Errorf("serve: %w", err)
		}
	}
	ln, err := web.Listen(ctx, opts.addr)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	srv := web.New(web.Config{
		Analysis: cfg, Location: loc, Version: version, Vendor: oui.Describe,
		DevOrigins: opts.devOrigins, NoTempCopy: opts.noTempCopy, Log: log,
	})
	url := "http://" + ln.Addr().String() + "/"
	log.Info("svanalyzer serve: интерфейс запущен", "url", url, "timezone", loc.String())
	if !opts.noBrowser {
		if err := openBrowser(ctx, url); err != nil {
			log.Warn("не удалось открыть браузер, откройте адрес вручную", "url", url, "err", err)
		}
	}
	if err := srv.Serve(ctx, ln); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	log.Info("svanalyzer serve: остановлен")
	return nil
}

// openBrowser открывает url в браузере по умолчанию; переменная — для
// тестов.
var openBrowser = func(ctx context.Context, url string) error {
	name, args := "xdg-open", []string{url}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	}
	// url — адрес этого сервера на 127.0.0.1, не ввод пользователя.
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // программа из списка выше
	if err := cmd.Start(); err != nil {
		return err
	}
	// Процесс открытия браузера завершается сразу; ждём его в фоне,
	// чтобы не оставлять зомби.
	go func() { _ = cmd.Wait() }() //nolint:gosec // результат открытия не важен
	return nil
}

// parseServeArgs разбирает флаги serve.
func parseServeArgs(args []string, errOut io.Writer) (serveOptions, error) {
	var opts serveOptions
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&opts.addr, "addr", "127.0.0.1:0",
		"`адрес` сервера: только 127.0.0.1, [::1] или localhost; порт 0 — свободный")
	fs.BoolVar(&opts.noBrowser, "no-browser", false, "не открывать браузер")
	fs.StringVar(&opts.tz, "tz", "Local",
		"часовой `пояс` времён отчётов: имя IANA (Europe/Moscow), Local — пояс машины, UTC")
	fs.StringVar(&opts.configPath, "config", "", "пороги анализа из YAML-`файла` (docs/config.example.yaml)")
	fs.BoolVar(&opts.noTempCopy, "no-temp-copy", false,
		"не сохранять временную копию загруженных через браузер файлов: без неё у загрузки нет "+
			"детального ряда, осциллограммы и фрагмента pcap")
	fs.Var(&opts.devOrigins, "dev-origin",
		"разрешить запросы с `Origin` сервера разработки фронтенда (task web-dev), можно несколько раз")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(),
			"Использование: svanalyzer serve [--addr 127.0.0.1:0] [--no-browser] [--tz Europe/Moscow] "+
				"[--config cfg.yaml] [--no-temp-copy]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return opts, fmt.Errorf("serve: %w", err)
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("serve: лишние аргументы %q", fs.Args())
	}
	return opts, nil
}
