package analysis

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Выгрузка фрагмента дампа [PLAN, этап 6]: кадры файлов анализа
// с меткой в [From, To] — все или только кадры потока — в классический
// pcap (capture.PcapWriter). Кадры нескольких файлов сливаются по времени,
// как при анализе.

// Пределы фрагмента.
const (
	FragmentMaxSpan  = 60 * time.Second
	FragmentMaxBytes = 200 << 20
)

// FragmentQuery — запрос фрагмента.
type FragmentQuery struct {
	From, To int64
	// Stream — только кадры потока (у объединённого A+B — кадры обоих
	// потоков LAN); < 0 — все кадры.
	Stream int
	Open   FileOpener
	// Nano и FCS — формат выхода (capture.NewPcapWriter).
	Nano bool
	FCS  int
}

// FragmentBytes оценивает размер фрагмента по индексу смещений: байты
// файлов между контрольными точками вокруг [from, to]; для потока —
// пропорционально доле его кадров в файле.
func (r *Result) FragmentBytes(from, to int64, stream int) int64 {
	var total float64
	files := r.fragmentFiles(stream)
	for _, file := range files {
		pts := r.index[file]
		if len(pts) == 0 {
			continue
		}
		i := max(sort.Search(len(pts), func(i int) bool { return pts[i].TS > from })-1, 0)
		j := sort.Search(len(pts), func(i int) bool { return pts[i].TS > to })
		var b float64
		if j < len(pts) {
			b = float64(pts[j].Offset - pts[i].Offset)
		} else {
			// За последней точкой — по средней плотности файла.
			last := pts[len(pts)-1]
			b = float64(last.Offset - pts[i].Offset)
			if span := last.TS - pts[0].TS; span > 0 && to > last.TS {
				b += float64(last.Offset-pts[0].Offset) / float64(span) * float64(to-last.TS)
			}
		}
		if stream >= 0 {
			b *= r.streamShare(stream, file)
		}
		total += b
	}
	return int64(total)
}

// streamShare — доля кадров потока (и его потоков LAN) в кадрах файла.
func (r *Result) streamShare(stream, file int) float64 {
	fi := &r.Files[file]
	if fi.Frames == 0 {
		return 1
	}
	var n uint64
	for _, k := range r.fragmentStreams(stream) {
		if r.Streams[k].Source.File == file {
			n += r.Streams[k].Frames
		}
	}
	return min(float64(n)/float64(fi.Frames), 1)
}

// fragmentStreams — потоки, кадры которых входят во фрагмент потока
// stream: сам поток или потоки LAN объединённого.
func (r *Result) fragmentStreams(stream int) []int {
	m := &r.Streams[stream]
	if m.Source.File != CombinedFile {
		return []int{stream}
	}
	var out []int
	for k := range r.Streams {
		if o := &r.Streams[k]; o.Key == m.Key && o.Source.File != CombinedFile {
			out = append(out, k)
		}
	}
	return out
}

// fragmentFiles — файлы фрагмента: все или файлы потоков stream.
func (r *Result) fragmentFiles(stream int) []int {
	var out []int
	if stream < 0 {
		for f := range r.Files {
			out = append(out, f)
		}
		return out
	}
	for _, k := range r.fragmentStreams(stream) {
		if f := r.Streams[k].Source.File; !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// CheckFragment проверяет запрос фрагмента до записи ответа.
func (r *Result) CheckFragment(q *FragmentQuery) error {
	switch {
	case q.From > q.To:
		return ErrBadRange
	case q.To-q.From > int64(FragmentMaxSpan):
		return fmt.Errorf("%w: %.1f с, не больше %v", ErrSpanTooLong, float64(q.To-q.From)/1e9, FragmentMaxSpan)
	case q.Stream >= len(r.Streams):
		return fmt.Errorf("%w: %d", ErrBadStream, q.Stream)
	}
	if q.Open == nil {
		return ErrNoFile
	}
	for _, f := range r.fragmentFiles(q.Stream) {
		if !r.HasIndex(f) {
			return ErrNoFile
		}
	}
	if b := r.FragmentBytes(q.From, q.To, q.Stream); b > FragmentMaxBytes {
		return fmt.Errorf("%w: фрагмент ≈ %d МБ, не больше %d МБ — сократите интервал или выберите поток",
			ErrSpanTooLong, b>>20, FragmentMaxBytes>>20)
	}
	return nil
}

// Fragment пишет фрагмент в w и возвращает число кадров.
func (r *Result) Fragment(ctx context.Context, q *FragmentQuery, w io.Writer) (frames int, err error) {
	if err := r.CheckFragment(q); err != nil {
		return 0, err
	}
	files := r.fragmentFiles(q.Stream)
	srcs := make([]capture.Source, 0, len(files))
	defer func() {
		for _, s := range srcs {
			err = errors.Join(err, s.(*capture.File).Close())
		}
	}()
	for _, f := range files {
		fh, err := q.Open(f, checkpointAt(r.index[f], q.From))
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrNoFile, err)
		}
		srcs = append(srcs, fh)
	}
	pw, err := capture.NewPcapWriter(w, q.Nano, q.FCS)
	if err != nil {
		return 0, err
	}
	var match func(df *decode.Frame) bool
	if q.Stream >= 0 {
		ms := r.fragmentStreams(q.Stream)
		match = func(df *decode.Frame) bool {
			for _, k := range ms {
				m := &r.Streams[k]
				if !streamMatch(m, df) {
					continue
				}
				for i := range df.ASDUs {
					if string(df.ASDUs[i].SvID) == m.Key.SvID {
						return true
					}
				}
			}
			return false
		}
	}
	var src capture.Source = capture.NewMerger(srcs...)
	var df decode.Frame
	err = capture.Each(ctx, src, func(f *capture.Frame) error {
		if f.TS > q.To {
			return errDetailStop
		}
		if f.TS < q.From {
			return nil
		}
		if match != nil && (df.DecodeWith(f.Data, r.decode) != nil || !match(&df)) {
			return nil
		}
		if pw.Written() > FragmentMaxBytes {
			return fmt.Errorf("%w: больше %d МБ", ErrSpanTooLong, FragmentMaxBytes>>20)
		}
		frames++
		return pw.Write(f)
	})
	if errors.Is(err, errDetailStop) || errors.Is(err, capture.ErrTruncated) {
		// Обрезанная последняя запись — конец файла.
		err = nil
	}
	if err != nil {
		return frames, fmt.Errorf("фрагмент: %w", err)
	}
	return frames, pw.Flush()
}
