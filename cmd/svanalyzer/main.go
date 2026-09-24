// Command svanalyzer — анализатор дампов SV-потоков IEC 61850-9-2.
//
// Подкоманды:
//
//	dump     построчный разбор кадров SV (JSON Lines), для сверки декодера
//	analyze  анализ дампа, отчёт в JSON / xlsx
//	serve    локальный web-интерфейс на 127.0.0.1
//	version  версия сборки
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// version задаётся при сборке: -ldflags "-X main.version=...".
var version = "dev"

var errNotImplemented = errors.New("команда ещё не реализована")

const usageText = `svanalyzer — анализатор дампов SV-потоков IEC 61850-9-2

Использование:
  svanalyzer <команда> [аргументы]

Команды:
  dump     построчный разбор кадров SV (JSON Lines)
  analyze  анализ дампа, отчёт в JSON / xlsx
  serve    локальный web-интерфейс
  version  версия сборки
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "svanalyzer:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usage(out)
	}

	switch args[0] {
	case "version":
		_, err := fmt.Fprintln(out, version)
		return err
	case "dump", "analyze", "serve":
		return fmt.Errorf("%s: %w", args[0], errNotImplemented)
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
