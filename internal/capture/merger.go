package capture

import (
	"errors"
	"io"
)

// Merger сливает несколько источников по времени (k-way merge). Порядок
// кадров внутри источника сохраняется, даже если метки идут назад. При
// равных метках раньше выдаётся кадр источника с меньшим индексом.
//
// Источников обычно 2–3 (eth0/eth1/prp0), поэтому минимум ищется
// линейным проходом, а не кучей. Ошибка источника возвращается как
// *SourceError; после неё источник считается исчерпанным, следующие
// вызовы Next продолжают остальные.
type Merger struct {
	srcs  []Source
	heads []mergeHead
}

// mergeHead — очередной кадр источника с копией данных.
type mergeHead struct {
	f     Frame
	buf   []byte // собственный переиспользуемый буфер данных кадра
	fill  bool   // нужно прочитать следующий кадр
	ready bool   // f содержит невыданный кадр
}

// NewMerger создаёт слияние; индекс источника в srcs попадает в Frame.Source.
func NewMerger(srcs ...Source) *Merger {
	m := &Merger{
		srcs:  srcs,
		heads: make([]mergeHead, len(srcs)),
	}
	for i := range m.heads {
		m.heads[i].fill = true
	}
	return m
}

// Next выдаёт следующий по времени кадр; io.EOF — все источники исчерпаны.
func (m *Merger) Next(f *Frame) error {
	for i := range m.heads {
		if m.heads[i].fill {
			if err := m.refill(i); err != nil {
				return err
			}
		}
	}
	best := -1
	for i := range m.heads {
		h := &m.heads[i]
		if h.ready && (best < 0 || h.f.TS < m.heads[best].f.TS) {
			best = i
		}
	}
	if best < 0 {
		return io.EOF
	}
	h := &m.heads[best]
	*f = h.f
	h.ready, h.fill = false, true
	return nil
}

// refill читает следующий кадр источника i и копирует его данные.
func (m *Merger) refill(i int) error {
	h := &m.heads[i]
	h.fill = false
	err := m.srcs[i].Next(&h.f)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return &SourceError{Source: i, Err: err}
	}
	h.buf = append(h.buf[:0], h.f.Data...)
	h.f.Data = h.buf
	h.f.Source = i
	h.ready = true
	return nil
}

// Stats возвращает сумму счётчиков источников.
func (m *Merger) Stats() Stats {
	var s Stats
	for _, src := range m.srcs {
		st := src.Stats()
		s.Frames += st.Frames
		s.Skipped += st.Skipped
		s.BytesRead += st.BytesRead
		s.Backwards += st.Backwards
	}
	return s
}
