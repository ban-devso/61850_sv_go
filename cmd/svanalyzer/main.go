// Command svanalyzer — анализатор дампов SV-потоков IEC 61850-9-2.
//
// Подкоманды:
//
//	dump     построчный разбор кадров SV (JSON Lines), для сверки декодера
//	analyze  анализ дампа, отчёт в JSON / CSV / xlsx
//	serve    локальный web-интерфейс на 127.0.0.1
//	version  версия сборки
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	// База поясов в бинарнике: на Windows time.LoadLocation («--tz
	// Europe/Moscow») без неё не работает.
	_ "time/tzdata"
)

// version задаётся при сборке: -ldflags "-X main.version=...".
var version = "dev"

const usageText = `svanalyzer — анализатор дампов SV-потоков IEC 61850-9-2

Использование:
  svanalyzer <команда> [аргументы]

Команды:
  dump     построчный разбор кадров SV (JSON Lines):
           dump <файл> [--limit N] [--svid ID] [--prp0]
  analyze  анализ дампа (файлы одного захвата: eth0, eth1, prp0), JSON:
           analyze <файл>... [--json out.json] [--csv events.csv]
           [--xlsx | --xlsx-path report.xlsx]
           [--tz Europe/Moscow|Local|UTC] [--config cfg.yaml]
           [--print-config]
  serve    локальный web-интерфейс на 127.0.0.1, открывает браузер:
           serve [--addr 127.0.0.1:0] [--no-browser] [--tz Europe/Moscow]
           [--config cfg.yaml] [--no-temp-copy]

Подробно о флагах: svanalyzer <команда> -h
  version  версия сборки
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "svanalyzer:", err)
		os.Exit(1)
	}
}

// run выполняет подкоманду: данные пишутся в out, журнал и справка
// по флагам — в errOut.
func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		return usage(out)
	}

	switch args[0] {
	case "version":
		_, err := fmt.Fprintln(out, version)
		return err
	case "dump":
		log := slog.New(slog.NewTextHandler(errOut, nil))
		return runDump(ctx, args[1:], out, errOut, log)
	case "analyze":
		log := slog.New(slog.NewTextHandler(errOut, nil))
		return runAnalyze(ctx, args[1:], out, errOut, log)
	case "serve":
		log := slog.New(slog.NewTextHandler(errOut, nil))
		return runServe(ctx, args[1:], errOut, log)
	case "help", "-h", "--help":
		return usage(out)
	default:
		return fmt.Errorf("неизвестная команда %q", args[0])
	}
}

func usage(out io.Writer) error {
	_, err := io.WriteString(out, usageText)
	return err
}
