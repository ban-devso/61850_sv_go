package analysis

import (
	"context"
	"fmt"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Run прогоняет конвейер capture → decode → Engine по источнику src (Reader
// одного файла или Merger нескольких; Frame.Source — индекс в files)
// и возвращает результат. Кадры не SV и слишком короткие подаются как
// df == nil.
func Run(ctx context.Context, cfg Config, files []FileInfo, src capture.Source) (*Result, error) {
	return RunWith(ctx, cfg, Options{}, files, src)
}

// RunWith — Run с дополнительными возможностями движка opts (ряды для
// графиков, индекс смещений).
func RunWith(ctx context.Context, cfg Config, opts Options, files []FileInfo, src capture.Source) (*Result, error) {
	e := NewEngineWith(cfg, opts, files)
	if err := e.run(ctx, src); err != nil {
		return nil, err
	}
	return e.Finish(), nil
}

// run подаёт в движок все кадры src.
func (e *Engine) run(ctx context.Context, src capture.Source) error {
	var df decode.Frame
	opt := e.cfg.DecodeOptions()
	err := capture.Each(ctx, src, func(cf *capture.Frame) error {
		if df.DecodeWith(cf.Data, opt) != nil {
			e.Feed(cf, nil)
			return nil
		}
		e.Feed(cf, &df)
		return nil
	})
	if err != nil {
		return fmt.Errorf("анализ: %w", err)
	}
	return nil
}
