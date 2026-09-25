package capture

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/gopacket/gopacket/pcapgo"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// TestPcapWriter: записанный pcap читается Reader и pcapgo с теми же
// метками, байтами и FCS; мкс — с отбрасыванием долей.
func TestPcapWriter(t *testing.T) {
	t.Parallel()
	frames := []Frame{
		{TS: svtest.Epoch + 1_234_567, Data: frameBytes(60, 1), OrigLen: 60},
		{TS: svtest.Epoch + 1_999_999_999, Data: frameBytes(70, 2), OrigLen: 90},
	}
	for _, tt := range []struct {
		name string
		nano bool
		fcs  int
	}{
		{"нс с FCS", true, 4},
		{"мкс без флага FCS", false, FCSUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			pw, err := NewPcapWriter(&buf, tt.nano, tt.fcs)
			if err != nil {
				t.Fatal(err)
			}
			for i := range frames {
				if err := pw.Write(&frames[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := pw.Flush(); err != nil {
				t.Fatal(err)
			}
			if pw.Written() != int64(buf.Len()) {
				t.Fatalf("Written %d, записано %d", pw.Written(), buf.Len())
			}
			r, err := NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if f := r.Format(); f.Nanosecond() != tt.nano || f.FCSLen() != tt.fcs {
				t.Fatalf("формат: нс %v, FCS %d", f.Nanosecond(), f.FCSLen())
			}
			for i := range frames {
				var f Frame
				if err := r.Next(&f); err != nil {
					t.Fatal(err)
				}
				want := frames[i].TS
				if !tt.nano {
					want -= want % 1000
				}
				if f.TS != want || !bytes.Equal(f.Data, frames[i].Data) || f.OrigLen != frames[i].OrigLen {
					t.Fatalf("кадр %d: %d %d, ожидается %d %d", i, f.TS, f.OrigLen, want, frames[i].OrigLen)
				}
			}
			var f Frame
			if err := r.Next(&f); !errors.Is(err, io.EOF) {
				t.Fatalf("после кадров: %v", err)
			}
			pr, err := pcapgo.NewReader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for {
				data, ci, err := pr.ReadPacketData()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(data, frames[n].Data) || ci.Length != frames[n].OrigLen {
					t.Fatalf("pcapgo: кадр %d", n)
				}
				n++
			}
			if n != len(frames) {
				t.Fatalf("pcapgo: %d кадров", n)
			}
		})
	}
}

// TestFormatNanosecond: разрешение меток pcapng — по интерфейсам.
func TestFormatNanosecond(t *testing.T) {
	t.Parallel()
	pkts := seekPackets()
	for _, tt := range []struct {
		ifaces []svtest.NgInterface
		want   bool
	}{
		{[]svtest.NgInterface{{Name: "eth0"}, {Name: "eth1"}}, false},
		{[]svtest.NgInterface{{Name: "eth0"}, {Name: "eth1", TSResolution: 9}}, true},
	} {
		var buf bytes.Buffer
		if err := svtest.WritePcapNG(&buf, pkts, tt.ifaces); err != nil {
			t.Fatal(err)
		}
		r, err := NewReader(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		var f Frame
		for r.Next(&f) == nil {
		}
		if fm := r.Format(); fm.Nanosecond() != tt.want || fm.FCSLen() != FCSUnknown {
			t.Errorf("%+v: нс %v, FCS %d", tt.ifaces, fm.Nanosecond(), fm.FCSLen())
		}
	}
}
