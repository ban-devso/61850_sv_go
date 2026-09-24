package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// fakeSource выдаёт кадры с заданными метками; данные — один байт метки
// в общем переиспользуемом буфере (проверка, что Merger их копирует).
type fakeSource struct {
	ts  []int64
	i   int
	buf [8]byte
	err error // ошибка вместо io.EOF в конце
}

func (s *fakeSource) Next(f *Frame) error {
	if s.i == len(s.ts) {
		if s.err != nil {
			return s.err
		}
		return io.EOF
	}
	ts := s.ts[s.i]
	s.i++
	binary.LittleEndian.PutUint64(s.buf[:], uint64(ts))
	*f = Frame{Num: uint64(s.i), TS: ts, Data: s.buf[:], OrigLen: 8}
	return nil
}

func (s *fakeSource) Stats() Stats { return Stats{Frames: uint64(s.i), BytesRead: int64(s.i)} }

type merged struct {
	src int
	num uint64
	ts  int64
}

func mergeAll(t *testing.T, m *Merger) ([]merged, error) {
	t.Helper()
	var (
		res []merged
		f   Frame
	)
	for {
		err := m.Next(&f)
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return res, err
		}
		if got := int64(binary.LittleEndian.Uint64(f.Data)); got != f.TS {
			t.Fatalf("данные кадра %d испорчены: %d", f.TS, got)
		}
		res = append(res, merged{src: f.Source, num: f.Num, ts: f.TS})
	}
}

func TestMerger(t *testing.T) {
	tests := []struct {
		name string
		srcs [][]int64
		want []merged
	}{
		{
			name: "чередование",
			srcs: [][]int64{{1, 3, 5}, {2, 4, 6}},
			want: []merged{{0, 1, 1}, {1, 1, 2}, {0, 2, 3}, {1, 2, 4}, {0, 3, 5}, {1, 3, 6}},
		},
		{
			name: "равные метки — меньший индекс раньше",
			srcs: [][]int64{{5, 5}, {5}, {5}},
			want: []merged{{0, 1, 5}, {0, 2, 5}, {1, 1, 5}, {2, 1, 5}},
		},
		{
			name: "метка назад сохраняет порядок источника",
			srcs: [][]int64{{10, 20, 15, 30}, {12, 25}},
			want: []merged{{0, 1, 10}, {1, 1, 12}, {0, 2, 20}, {0, 3, 15}, {1, 2, 25}, {0, 4, 30}},
		},
		{
			name: "пустой источник",
			srcs: [][]int64{{}, {1, 2}},
			want: []merged{{1, 1, 1}, {1, 2, 2}},
		},
		{
			name: "все пусты",
			srcs: [][]int64{{}, {}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcs := make([]Source, len(tt.srcs))
			for i, ts := range tt.srcs {
				srcs[i] = &fakeSource{ts: ts}
			}
			m := NewMerger(srcs...)
			res, err := mergeAll(t, m)
			mustNil(t, err)
			if len(res) != len(tt.want) {
				t.Fatalf("получено %v, ожидалось %v", res, tt.want)
			}
			for i := range res {
				if res[i] != tt.want[i] {
					t.Fatalf("получено %v, ожидалось %v", res, tt.want)
				}
			}
			var f Frame
			if err := m.Next(&f); !errors.Is(err, io.EOF) {
				t.Errorf("после конца: %v", err)
			}
			if st := m.Stats(); st.Frames != uint64(len(tt.want)) {
				t.Errorf("Stats = %+v", st)
			}
		})
	}
}

func TestMergerSourceError(t *testing.T) {
	bad := &fakeSource{ts: []int64{1, 3}, err: &FrameError{Num: 3, Err: ErrTruncated}}
	m := NewMerger(bad, &fakeSource{ts: []int64{2, 4}})
	res, err := mergeAll(t, m)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("ошибка %v", err)
	}
	var se *SourceError
	if !errors.As(err, &se) || se.Source != 0 {
		t.Fatalf("ожидался *SourceError источника 0: %#v", err)
	}
	var fe *FrameError
	if !errors.As(err, &fe) || fe.Num != 3 {
		t.Fatalf("ожидался *FrameError кадра 3: %#v", err)
	}
	if len(res) != 3 {
		t.Fatalf("до ошибки %v", res)
	}
	// остальные источники дочитываются
	rest, err := mergeAll(t, m)
	mustNil(t, err)
	if len(rest) != 1 || rest[0] != (merged{1, 2, 4}) {
		t.Fatalf("после ошибки %v", rest)
	}
}

func TestMergerReaders(t *testing.T) {
	le := binary.LittleEndian
	a := pcapFile(le, false, 1,
		pcapRec{sec: 1, frac: 0, data: frameBytes(30, 1)},
		pcapRec{sec: 1, frac: 20, data: frameBytes(30, 2)})
	b := pcapFile(le, true, 1,
		pcapRec{sec: 1, frac: 10_000, data: frameBytes(40, 3)})
	ra, err := NewReader(bytes.NewReader(a))
	mustNil(t, err)
	rb, err := NewReader(bytes.NewReader(b))
	mustNil(t, err)
	m := NewMerger(ra, rb)
	var (
		f   Frame
		src []int
		dat [][]byte
	)
	for {
		err := m.Next(&f)
		if errors.Is(err, io.EOF) {
			break
		}
		mustNil(t, err)
		src = append(src, f.Source)
		dat = append(dat, bytes.Clone(f.Data))
	}
	if len(src) != 3 || src[0] != 0 || src[1] != 1 || src[2] != 0 {
		t.Fatalf("источники %v", src)
	}
	if !bytes.Equal(dat[1], frameBytes(40, 3)) || !bytes.Equal(dat[2], frameBytes(30, 2)) {
		t.Error("данные кадров перепутаны")
	}
	if st := m.Stats(); st.BytesRead != int64(len(a)+len(b)) || st.Frames != 3 {
		t.Errorf("Stats = %+v", st)
	}
}

func TestEach(t *testing.T) {
	t.Run("до конца", func(t *testing.T) {
		n := 0
		err := Each(context.Background(), &fakeSource{ts: []int64{1, 2, 3}}, func(*Frame) error {
			n++
			return nil
		})
		if err != nil || n != 3 {
			t.Fatalf("n=%d err=%v", n, err)
		}
	})
	t.Run("ошибка fn прерывает", func(t *testing.T) {
		stop := errors.New("стоп")
		n := 0
		err := Each(context.Background(), &fakeSource{ts: []int64{1, 2, 3}}, func(*Frame) error {
			n++
			if n == 2 {
				return stop
			}
			return nil
		})
		if !errors.Is(err, stop) || n != 2 {
			t.Fatalf("n=%d err=%v", n, err)
		}
	})
	t.Run("ошибка источника", func(t *testing.T) {
		src := &fakeSource{ts: []int64{1}, err: &FrameError{Num: 2, Err: ErrTruncated}}
		err := Each(context.Background(), src, func(*Frame) error { return nil })
		if !errors.Is(err, ErrTruncated) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("отмена контекста", func(t *testing.T) {
		ts := make([]int64, 20000)
		ctx, cancel := context.WithCancel(context.Background())
		n := 0
		err := Each(ctx, &fakeSource{ts: ts}, func(*Frame) error {
			n++
			if n == 10 {
				cancel()
			}
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v", err)
		}
		if n > 10+eachCtxEvery {
			t.Errorf("после отмены обработано %d кадров", n)
		}
	})
	t.Run("отменённый заранее", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		n := 0
		err := Each(ctx, &fakeSource{ts: []int64{1}}, func(*Frame) error {
			n++
			return nil
		})
		if !errors.Is(err, context.Canceled) || n != 0 {
			t.Fatalf("n=%d err=%v", n, err)
		}
	})
}
