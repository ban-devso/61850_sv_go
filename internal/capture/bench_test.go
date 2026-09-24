package capture

import (
	"encoding/binary"
	"testing"
)

// genPcap — бесконечный pcap (LE, мкс): заголовок, затем записи кадров
// по frameLen байт с меткой, растущей на step мкс.
type genPcap struct {
	hdr  []byte
	rec  []byte
	off  int
	usec uint64
	step uint64
}

func newGenPcap(frameLen int, start, step uint64) *genPcap {
	g := &genPcap{
		hdr:  pcapFile(binary.LittleEndian, false, 1),
		rec:  make([]byte, 16+frameLen),
		usec: start,
		step: step,
	}
	copy(g.rec[16:], frameBytes(frameLen, 0))
	g.fill()
	g.off = -len(g.hdr)
	return g
}

func (g *genPcap) fill() {
	le := binary.LittleEndian
	le.PutUint32(g.rec[0:], uint32(g.usec/1e6))
	le.PutUint32(g.rec[4:], uint32(g.usec%1e6))
	le.PutUint32(g.rec[8:], uint32(len(g.rec)-16))
	le.PutUint32(g.rec[12:], uint32(len(g.rec)-16))
	g.usec += g.step
}

func (g *genPcap) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if g.off < 0 {
			c := copy(p[n:], g.hdr[len(g.hdr)+g.off:])
			g.off += c
			n += c
			continue
		}
		c := copy(p[n:], g.rec[g.off:])
		g.off += c
		n += c
		if g.off == len(g.rec) {
			g.off = 0
			g.fill()
		}
	}
	return n, nil
}

func BenchmarkReader(b *testing.B) {
	r, err := NewReader(newGenPcap(100, 0, 250))
	if err != nil {
		b.Fatal(err)
	}
	var f Frame
	b.SetBytes(16 + 100)
	b.ReportAllocs()
	for b.Loop() {
		if err := r.Next(&f); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMerger(b *testing.B) {
	ra, err := NewReader(newGenPcap(100, 0, 250))
	if err != nil {
		b.Fatal(err)
	}
	rb, err := NewReader(newGenPcap(100, 125, 250))
	if err != nil {
		b.Fatal(err)
	}
	m := NewMerger(ra, rb)
	var f Frame
	b.SetBytes(16 + 100)
	b.ReportAllocs()
	for b.Loop() {
		if err := m.Next(&f); err != nil {
			b.Fatal(err)
		}
	}
}
