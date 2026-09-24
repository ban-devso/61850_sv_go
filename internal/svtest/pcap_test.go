package svtest_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// pcapPackets — два потока с дробными микросекундами в метках.
func pcapPackets() []svtest.Packet {
	a := baseCfg(5)
	a.Rate = 4800
	a.NoASDU = 2
	b := baseCfg(5)
	b.SvID = "MU02"
	b.Delay = 1234
	return svtest.Mix(svtest.Generate(a), svtest.Generate(b))
}

func TestWritePcap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		opts  svtest.PcapOptions
		magic uint32
		snap  uint32
		link  layers.LinkType
		unit  int64
	}{
		{"мкс по умолчанию", svtest.PcapOptions{}, 0xA1B2C3D4, 262144, layers.LinkTypeEthernet, 1000},
		{"нс", svtest.PcapOptions{Nanosecond: true}, 0xA1B23C4D, 262144, layers.LinkTypeEthernet, 1},
		{"snaplen и linktype", svtest.PcapOptions{Snaplen: 65535, LinkType: 113}, 0xA1B2C3D4, 65535, 113, 1000},
	}
	pkts := pcapPackets()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			if err := svtest.WritePcap(&buf, pkts, tt.opts); err != nil {
				t.Fatal(err)
			}
			if got := binary.LittleEndian.Uint32(buf.Bytes()); got != tt.magic {
				t.Fatalf("magic %08X, want %08X", got, tt.magic)
			}
			r, err := pcapgo.NewReader(&buf)
			if err != nil {
				t.Fatal(err)
			}
			if r.Snaplen() != tt.snap || r.LinkType() != tt.link {
				t.Fatalf("snaplen %d linktype %d", r.Snaplen(), r.LinkType())
			}
			for i, p := range pkts {
				data, ci, err := r.ReadPacketData()
				if err != nil {
					t.Fatalf("кадр %d: %v", i, err)
				}
				if want := p.TS / tt.unit * tt.unit; ci.Timestamp.UnixNano() != want {
					t.Fatalf("кадр %d: TS %d, want %d", i, ci.Timestamp.UnixNano(), want)
				}
				if !bytes.Equal(data, p.Data) || ci.Length != len(p.Data) {
					t.Fatalf("кадр %d: данные различаются", i)
				}
			}
			if _, _, err := r.ReadPacketData(); !errors.Is(err, io.EOF) {
				t.Fatalf("лишние кадры: %v", err)
			}
		})
	}
}

func TestWritePcapSnaplen(t *testing.T) {
	t.Parallel()

	pkts := pcapPackets()[:1]
	var buf bytes.Buffer
	if err := svtest.WritePcap(&buf, pkts, svtest.PcapOptions{Snaplen: 40}); err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	data, ci, err := r.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 40 || ci.Length != len(pkts[0].Data) {
		t.Fatalf("захвачено %d из %d", len(data), ci.Length)
	}
}

func TestWritePcapNG(t *testing.T) {
	t.Parallel()

	cfg := svtest.StreamLE("AMU1", 5)
	cfg.Delay = 1234 // метки не кратны микросекунде
	eth0, eth1, prp0 := svtest.SplitPRP(svtest.Generate(cfg))
	for i := range eth1 {
		eth1[i].Iface = 1
	}
	for i := range prp0 {
		prp0[i].Iface = 2
	}
	pkts := svtest.Mix(eth0, eth1, prp0)
	ifaces := []svtest.NgInterface{
		{Name: "eth0", TSResolution: 6},
		{Name: "eth1", TSResolution: 9},
		{Name: "prp0"},
	}
	var buf bytes.Buffer
	if err := svtest.WritePcapNG(&buf, pkts, ifaces); err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	unit := []int64{1000, 1, 1000}
	for i, p := range pkts {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			t.Fatalf("кадр %d: %v", i, err)
		}
		if ci.InterfaceIndex != p.Iface {
			t.Fatalf("кадр %d: интерфейс %d, want %d", i, ci.InterfaceIndex, p.Iface)
		}
		if want := p.TS / unit[p.Iface] * unit[p.Iface]; ci.Timestamp.UnixNano() != want {
			t.Fatalf("кадр %d: TS %d, want %d", i, ci.Timestamp.UnixNano(), want)
		}
		if !bytes.Equal(data, p.Data) {
			t.Fatalf("кадр %d: данные различаются", i)
		}
	}
	if _, _, err := r.ReadPacketData(); !errors.Is(err, io.EOF) {
		t.Fatalf("лишние кадры: %v", err)
	}
	if r.NInterfaces() != 3 {
		t.Fatalf("интерфейсов %d", r.NInterfaces())
	}
	for i, want := range []string{"eth0", "eth1", "prp0"} {
		intf, err := r.Interface(i)
		if err != nil {
			t.Fatal(err)
		}
		if intf.Name != want || intf.LinkType != layers.LinkTypeEthernet {
			t.Fatalf("интерфейс %d: %q linktype %d", i, intf.Name, intf.LinkType)
		}
	}
}

func TestWritePcapNGDefaultAndErrors(t *testing.T) {
	t.Parallel()

	pkts := pcapPackets()
	var buf bytes.Buffer
	if err := svtest.WritePcapNG(&buf, pkts, nil); err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewNgReader(&buf, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		t.Fatal(err)
	}
	_, ci, err := r.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	if want := pkts[0].TS / 1000 * 1000; ci.Timestamp.UnixNano() != want {
		t.Fatalf("TS %d, want %d (мкс по умолчанию)", ci.Timestamp.UnixNano(), want)
	}

	bad := []svtest.Packet{{TS: svtest.Epoch, Data: pkts[0].Data, Iface: 1}}
	if err := svtest.WritePcapNG(io.Discard, bad, nil); err == nil {
		t.Fatal("нет ошибки для несуществующего интерфейса")
	}
	ifs := []svtest.NgInterface{{TSResolution: 12}}
	if err := svtest.WritePcapNG(io.Discard, pkts, ifs); err == nil {
		t.Fatal("нет ошибки для if_tsresol 12")
	}
}

func TestTempPcap(t *testing.T) {
	t.Parallel()

	pkts := pcapPackets()
	path := svtest.TempPcap(t, "two.pcap", pkts)
	if filepath.Base(path) != "two.pcap" {
		t.Fatalf("путь %s", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		if _, _, err := r.ReadPacketData(); err != nil {
			break
		}
		n++
	}
	if n != len(pkts) {
		t.Fatalf("кадров %d, want %d", n, len(pkts))
	}
}
