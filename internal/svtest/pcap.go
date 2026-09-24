package svtest

import (
	"io"
	"testing"
)

// PcapOptions — параметры записи классического pcap.
type PcapOptions struct {
	Nanosecond bool   // метки в нс (magic 0xA1B23C4D), иначе мкс
	Snaplen    uint32 // 0 — 262144, как на реальных дампах
	LinkType   uint32 // 0 — Ethernet (1)
}

// WritePcap пишет кадры в классический pcap через pcapgo.
func WritePcap(w io.Writer, pkts []Packet, opts PcapOptions) error {
	panic("svtest: WritePcap не реализован")
}

// NgInterface — описание интерфейса pcapng.
type NgInterface struct {
	Name     string
	LinkType uint16 // 0 — Ethernet (1)
	// TSResolution — if_tsresol: 6 — мкс, 9 — нс (0 — 6).
	TSResolution uint8
}

// WritePcapNG пишет кадры в pcapng через pcapgo; Packet.Iface — индекс
// в ifaces (пустой срез — один интерфейс Ethernet в мкс).
func WritePcapNG(w io.Writer, pkts []Packet, ifaces []NgInterface) error {
	panic("svtest: WritePcapNG не реализован")
}

// TempPcap пишет кадры во временный pcap (мкс) и возвращает путь к нему.
func TempPcap(tb testing.TB, name string, pkts []Packet) string {
	tb.Helper()
	panic("svtest: TempPcap не реализован")
}
