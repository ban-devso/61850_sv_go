package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/oui"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

var errAnalyzeArgs = errors.New("analyze: нужен хотя бы один файл дампа")

// analyzeOptions — флаги подкоманды analyze.
type analyzeOptions struct {
	paths       []string
	jsonPath    string // "" — JSON в stdout
	csvPath     string // "" — без CSV событий
	xlsx        bool   // xlsx рядом с первым дампом (defaultXLSXPath)
	xlsxPath    string // "" — без xlsx или, при xlsx, рядом с дампом
	configPath  string // "" — пороги по умолчанию
	tz          string // пояс времён отчёта: IANA, Local, UTC
	printConfig bool
}

// runAnalyze выполняет `svanalyzer analyze`: файлы — один захват с разных
// интерфейсов (eth0/eth1/prp0), сливаются по времени [PLAN 2.7]. JSON
// отчёта — в --json или в out, CSV событий — в --csv, xlsx — рядом
// с первым дампом (--xlsx) или в --xlsx-path, сводка — в журнал.
func runAnalyze(ctx context.Context, args []string, out, errOut io.Writer, log *slog.Logger) error {
	opts, err := parseAnalyzeArgs(args, errOut)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	loc, err := loadLocation(opts.tz)
	if err != nil {
		return fmt.Errorf("analyze: %w", err)
	}
	cfg := analysis.DefaultConfig()
	if opts.configPath != "" {
		if cfg, err = analysis.LoadConfig(opts.configPath); err != nil {
			return fmt.Errorf("analyze: %w", err)
		}
	}
	if opts.printConfig {
		_, err := out.Write(analysis.FormatConfig(&cfg))
		return err
	}

	start := time.Now()
	res, st, inputs, err := analyzeFiles(ctx, cfg, opts.paths)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("analyze: прервано: %w", err)
		}
		return fmt.Errorf("analyze: %w", err)
	}
	elapsed := time.Since(start)
	rep := report.Build(res, report.Options{
		Location: loc, Version: version, Vendor: oui.Describe,
		AnalyzedAt: start, Duration: elapsed, Inputs: inputs,
	})
	if err := writeOutput(opts.jsonPath, out, rep.WriteJSON); err != nil {
		return fmt.Errorf("analyze: запись JSON: %w", err)
	}
	if opts.csvPath != "" {
		if err := writeOutput(opts.csvPath, nil, rep.WriteEventsCSV); err != nil {
			return fmt.Errorf("analyze: запись CSV: %w", err)
		}
	}
	if path := opts.xlsxFile(); path != "" {
		if err := writeOutput(path, nil, rep.WriteXLSX); err != nil {
			return fmt.Errorf("analyze: запись xlsx: %w", err)
		}
		log.Info("xlsx записан", "path", path)
	}
	logSummary(log, rep, st, elapsed)
	return nil
}

// xlsxFile — путь xlsx: --xlsx-path, при одном --xlsx — рядом с первым
// дампом; "" — xlsx не нужен.
func (o *analyzeOptions) xlsxFile() string {
	switch {
	case o.xlsxPath != "":
		return o.xlsxPath
	case o.xlsx:
		return defaultXLSXPath(o.paths[0])
	default:
		return ""
	}
}

// defaultXLSXPath — xlsx в каталоге дампа с именем, как у legacy-версии:
// «61850_9_2_pcap_<имя дампа>.xlsx», но без расширения дампа (legacy
// оставляет его: «…_eth0.pcap.xlsx»). При нескольких файлах — по первому.
func defaultXLSXPath(dump string) string {
	name := filepath.Base(dump)
	name = strings.TrimSuffix(name, filepath.Ext(name))
	return filepath.Join(filepath.Dir(dump), "61850_9_2_pcap_"+name+".xlsx")
}

// loadLocation возвращает пояс по имени флага --tz: "Local" (по умолчанию)
// — локальный пояс машины, "UTC" или имя IANA («Europe/Moscow»).
func loadLocation(name string) (*time.Location, error) {
	switch {
	case name == "" || strings.EqualFold(name, "local"):
		return localLocation(), nil
	case strings.EqualFold(name, "utc"):
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("неизвестный часовой пояс %q (нужно имя IANA, например Europe/Moscow, "+
			"или Local, UTC): %w", name, err)
	}
	return loc, nil
}

// localLocation — локальный пояс под именем IANA, если его удаётся узнать
// (переменная TZ или ссылка /etc/localtime), чтобы в шапке отчёта было
// «Europe/Moscow», а не «Local»; иначе time.Local.
func localLocation() *time.Location {
	name := os.Getenv("TZ")
	if name == "" {
		if link, err := os.Readlink("/etc/localtime"); err == nil {
			if _, after, ok := strings.Cut(link, "zoneinfo/"); ok {
				name = after
			}
		}
	}
	if name != "" && !strings.HasPrefix(name, ":") {
		if loc, err := time.LoadLocation(name); err == nil {
			return loc
		}
	}
	return time.Local
}

// analyzeFiles открывает файлы и прогоняет их через analysis.Run.
func analyzeFiles(ctx context.Context, cfg analysis.Config, paths []string) (
	res *analysis.Result, st capture.Stats, inputs []report.Input, err error,
) {
	files := make([]*capture.File, 0, len(paths))
	defer func() {
		for _, f := range files {
			err = errors.Join(err, f.Close())
		}
	}()
	srcs := make([]capture.Source, 0, len(paths))
	infos := make([]analysis.FileInfo, 0, len(paths))
	inputs = make([]report.Input, 0, len(paths))
	for _, p := range paths {
		f, err := capture.Open(p)
		if err != nil {
			return nil, st, nil, err
		}
		files = append(files, f)
		srcs = append(srcs, f)
		infos = append(infos, analysis.FileInfo{Name: filepath.Base(p)})
		inputs = append(inputs, report.Input{Path: p, Size: f.Size()})
	}
	src := srcs[0]
	if len(srcs) > 1 {
		src = capture.NewMerger(srcs...)
	}
	res, err = analysis.Run(ctx, cfg, infos, src)
	return res, src.Stats(), inputs, err
}

// writeOutput пишет write в файл path или, при path == "", в out.
func writeOutput(path string, out io.Writer, write func(io.Writer) error) (err error) {
	if path == "" {
		return write(out)
	}
	f, err := os.Create(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return write(f)
}

// parseAnalyzeArgs разбирает флаги analyze; флаги допускаются и после
// имён файлов.
func parseAnalyzeArgs(args []string, errOut io.Writer) (analyzeOptions, error) {
	var opts analyzeOptions
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&opts.jsonPath, "json", "", "записать JSON отчёта в `файл` (по умолчанию — stdout)")
	fs.StringVar(&opts.csvPath, "csv", "", "записать события в CSV-`файл` (UTF-8 с BOM, разделитель «;»)")
	fs.BoolVar(&opts.xlsx, "xlsx", false,
		"записать xlsx-отчёт рядом с первым дампом: 61850_9_2_pcap_<имя дампа>.xlsx")
	fs.StringVar(&opts.xlsxPath, "xlsx-path", "", "записать xlsx-отчёт в `файл` (включает --xlsx)")
	fs.StringVar(&opts.tz, "tz", "Local",
		"часовой `пояс` времён отчёта: имя IANA (Europe/Moscow), Local — пояс машины, UTC")
	fs.StringVar(&opts.configPath, "config", "", "пороги анализа из YAML-`файла` (docs/config.example.yaml)")
	fs.BoolVar(&opts.printConfig, "print-config", false, "вывести пороги (с учётом --config) в YAML и выйти")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(),
			"Использование: svanalyzer analyze <файл>... [--json out.json] [--csv events.csv] "+
				"[--xlsx | --xlsx-path report.xlsx] [--tz Europe/Moscow] [--config cfg.yaml]")
		fs.PrintDefaults()
	}
	for {
		if err := fs.Parse(args); err != nil {
			return opts, fmt.Errorf("analyze: %w", err)
		}
		if fs.NArg() == 0 {
			break
		}
		opts.paths = append(opts.paths, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(opts.paths) == 0 && !opts.printConfig {
		return opts, errAnalyzeArgs
	}
	return opts, nil
}

// logSummary пишет итоговую сводку: потоки, события по серьёзности и
// кодам, время работы, скорость и пик памяти.
func logSummary(log *slog.Logger, rep *report.Report, st capture.Stats, elapsed time.Duration) {
	sec := max(elapsed.Seconds(), 1e-9)
	log.Info("analyze завершён",
		"files", len(rep.Files),
		"streams", len(rep.Streams),
		"events", rep.NumEvents(),
		"errors", rep.Counts.E,
		"warnings", rep.Counts.W,
		"info", rep.Counts.I,
		"overflow", rep.Overflow,
		"timezone", rep.Zone.String(),
		"frames", st.Frames,
		"elapsed", elapsed.Round(time.Millisecond),
		"frames_per_s", int64(float64(st.Frames)/sec),
		"mb_per_s", float64(int64(float64(st.BytesRead)/sec/1e5))/10,
		"peak_rss_mb", peakRSS()>>20,
	)
	for _, sev := range []string{"E", "W", "I"} {
		for _, c := range rep.Counts.ByCode {
			if n := severityCount(c, sev); n > 0 {
				log.Info("события", "severity", sev, "code", c.Code, "count", n)
			}
		}
	}
}

// severityCount — число событий кода c серьёзности sev.
func severityCount(c report.CodeCount, sev string) uint64 {
	switch sev {
	case "E":
		return c.E
	case "W":
		return c.W
	default:
		return c.I
	}
}
