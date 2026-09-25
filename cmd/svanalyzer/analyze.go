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
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
)

var errAnalyzeArgs = errors.New("analyze: нужен хотя бы один файл дампа")

// analyzeOptions — флаги подкоманды analyze.
type analyzeOptions struct {
	paths       []string
	jsonPath    string // "" — JSON в stdout
	configPath  string // "" — пороги по умолчанию
	printConfig bool
}

// runAnalyze выполняет `svanalyzer analyze`: файлы — один захват с разных
// интерфейсов (eth0/eth1/prp0), сливаются по времени [PLAN 2.7]. JSON
// результата — в --json или в out, сводка — в журнал.
func runAnalyze(ctx context.Context, args []string, out, errOut io.Writer, log *slog.Logger) error {
	opts, err := parseAnalyzeArgs(args, errOut)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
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
	if err := writeJSON(opts.jsonPath, out, res, inputs); err != nil {
		return fmt.Errorf("analyze: запись JSON: %w", err)
	}
	logSummary(log, res, st, elapsed)
	return nil
}

// analyzeFiles открывает файлы и прогоняет их через analysis.Run.
func analyzeFiles(ctx context.Context, cfg analysis.Config, paths []string) (
	res *analysis.Result, st capture.Stats, inputs []inputFile, err error,
) {
	files := make([]*capture.File, 0, len(paths))
	defer func() {
		for _, f := range files {
			err = errors.Join(err, f.Close())
		}
	}()
	srcs := make([]capture.Source, 0, len(paths))
	infos := make([]analysis.FileInfo, 0, len(paths))
	inputs = make([]inputFile, 0, len(paths))
	for _, p := range paths {
		f, err := capture.Open(p)
		if err != nil {
			return nil, st, nil, err
		}
		files = append(files, f)
		srcs = append(srcs, f)
		infos = append(infos, analysis.FileInfo{Name: filepath.Base(p)})
		inputs = append(inputs, inputFile{path: p, size: f.Size()})
	}
	src := srcs[0]
	if len(srcs) > 1 {
		src = capture.NewMerger(srcs...)
	}
	res, err = analysis.Run(ctx, cfg, infos, src)
	return res, src.Stats(), inputs, err
}

// writeJSON пишет результат в файл path или, при path == "", в out.
func writeJSON(path string, out io.Writer, res *analysis.Result, inputs []inputFile) (err error) {
	if path == "" {
		return writeResult(out, res, inputs)
	}
	f, err := os.Create(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return writeResult(f, res, inputs)
}

// parseAnalyzeArgs разбирает флаги analyze; флаги допускаются и после
// имён файлов.
func parseAnalyzeArgs(args []string, errOut io.Writer) (analyzeOptions, error) {
	var opts analyzeOptions
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&opts.jsonPath, "json", "", "записать JSON результата в `файл` (по умолчанию — stdout)")
	fs.StringVar(&opts.configPath, "config", "", "пороги анализа из YAML-`файла` (docs/config.example.yaml)")
	fs.BoolVar(&opts.printConfig, "print-config", false, "вывести пороги (с учётом --config) в YAML и выйти")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(),
			"Использование: svanalyzer analyze <файл>... [--json out.json] [--config cfg.yaml]")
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
func logSummary(log *slog.Logger, res *analysis.Result, st capture.Stats, elapsed time.Duration) {
	bySev := countsBySeverity(res)
	sec := max(elapsed.Seconds(), 1e-9)
	log.Info("analyze завершён",
		"files", len(res.Files),
		"streams", len(res.Streams),
		"events", len(res.Events),
		"errors", bySev[analysis.Error],
		"warnings", bySev[analysis.Warning],
		"info", bySev[analysis.Info],
		"overflow", res.Overflow,
		"frames", st.Frames,
		"elapsed", elapsed.Round(time.Millisecond),
		"frames_per_s", int64(float64(st.Frames)/sec),
		"mb_per_s", float64(int64(float64(st.BytesRead)/sec/1e5))/10,
		"peak_rss_mb", peakRSS()>>20,
	)
	for _, sev := range []analysis.Severity{analysis.Error, analysis.Warning, analysis.Info} {
		for c := analysis.Code(1); int(c) < analysis.NumCodes; c++ {
			if n := codeCount(res, c, sev); n > 0 {
				log.Info("события", "severity", sev.String(), "code", c.String(), "count", n)
			}
		}
	}
}

// codeCount — число событий кода c серьёзности sev. Серьёзность события
// может отличаться от серьёзности кода: SMPCNT0_PHASE — W или E, артефакты
// старта захвата PRP_SEQ_GAP и PRP_LAN_MISSING — I. Иная серьёзность
// считается по сохранённым событиям, серьёзность кода — остаток Counts
// (при переполнении события сверх лимита попадают в неё).
func codeCount(res *analysis.Result, c analysis.Code, sev analysis.Severity) uint64 {
	def := c.DefaultSeverity()
	var other [analysis.Error + 1]uint64
	for i := range res.Events {
		if ev := &res.Events[i]; ev.Code == c && ev.Severity != def && ev.Severity <= analysis.Error {
			other[ev.Severity] += uint64(ev.Count)
		}
	}
	total := res.Counts[c]
	if sev != def {
		if sev > analysis.Error {
			return 0
		}
		return min(other[sev], total)
	}
	var sum uint64
	for _, n := range other {
		sum += n
	}
	return total - min(sum, total)
}

// countsBySeverity — число событий по серьёзности.
func countsBySeverity(res *analysis.Result) map[analysis.Severity]uint64 {
	m := make(map[analysis.Severity]uint64, 3)
	for _, sev := range []analysis.Severity{analysis.Error, analysis.Warning, analysis.Info} {
		for c := analysis.Code(1); int(c) < analysis.NumCodes; c++ {
			m[sev] += codeCount(res, c, sev)
		}
	}
	return m
}
