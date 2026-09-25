package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// Запись классического pcap — выгрузка фрагмента дампа [06, «Этап 6»].
// Формат выхода всегда pcap (little-endian, linktype Ethernet): фрагмент
// может сливать кадры нескольких файлов, а pcapng с интерфейсами разных
// файлов этого не даёт без переписывания блоков IDB.

// pcapSnaplen — snaplen заголовка, как у реальных дампов [05, 11.1].
const pcapSnaplen = 262144

// Nanosecond сообщает, что метки файла точнее микросекунды: pcap с magic
// наносекунд или pcapng с интерфейсом разрешения выше 1 мкс.
func (f *Format) Nanosecond() bool {
	if !f.pcapng {
		return f.tsMul == 1
	}
	for i := range f.ifaces {
		if in := &f.ifaces[i]; in.binary || in.div != 0 || in.mul < 1000 {
			return true
		}
	}
	return false
}

// FCSLen — длина FCS в кадрах файла (0 или 4) либо FCSUnknown: у pcap —
// по флагу linktype, у pcapng — общая для всех интерфейсов if_fcslen.
func (f *Format) FCSLen() int {
	if !f.pcapng {
		return f.pcapFCS
	}
	n := FCSUnknown
	for i := range f.ifaces {
		switch l := f.ifaces[i].fcsLen; {
		case i == 0:
			n = l
		case l != n:
			return FCSUnknown
		}
	}
	return n
}

// PcapWriter пишет кадры в классический pcap little-endian с linktype
// Ethernet; метки — в мкс (с отбрасыванием долей) или нс.
type PcapWriter struct {
	w    *bufio.Writer
	nano bool
	hdr  [pcapRecLen]byte
	n    int64 // записано байт
}

// NewPcapWriter пишет заголовок pcap: nano — метки в нс (magic 0xA1B23C4D),
// fcs — длина FCS в кадрах (4 — флаг FCS в поле linktype, как читает
// Reader; 0 или FCSUnknown — без флага).
func NewPcapWriter(w io.Writer, nano bool, fcs int) (*PcapWriter, error) {
	pw := &PcapWriter{w: bufio.NewWriterSize(w, 1<<16), nano: nano}
	magic := uint32(magicMicro)
	if nano {
		magic = magicNano
	}
	link := uint32(LinkTypeEthernet)
	if fcs == 4 {
		link |= pcapFCSFlag | 2<<29 // длина FCS в 16-битных словах
	}
	var h [pcapHdrLen]byte
	le := binary.LittleEndian
	le.PutUint32(h[0:], magic)
	le.PutUint16(h[4:], 2)
	le.PutUint16(h[6:], 4)
	le.PutUint32(h[16:], pcapSnaplen)
	le.PutUint32(h[20:], link)
	if err := pw.write(h[:]); err != nil {
		return nil, err
	}
	return pw, nil
}

// Write дописывает кадр: метку, байты и исходную длину.
func (pw *PcapWriter) Write(f *Frame) error {
	sec, frac := f.TS/1e9, f.TS%1e9
	if frac < 0 {
		sec, frac = sec-1, frac+1e9
	}
	if !pw.nano {
		frac /= 1000
	}
	le := binary.LittleEndian
	h := pw.hdr[:]
	le.PutUint32(h[0:], uint32(sec))                          //nolint:gosec // секунды Unix в 32 битах pcap
	le.PutUint32(h[4:], uint32(frac))                         //nolint:gosec // < 1e9
	le.PutUint32(h[8:], uint32(len(f.Data)))                  //nolint:gosec // длина записи < maxRecordLen
	le.PutUint32(h[12:], uint32(max(f.OrigLen, len(f.Data)))) //nolint:gosec // длина кадра
	if err := pw.write(h); err != nil {
		return err
	}
	return pw.write(f.Data)
}

// Flush дописывает буфер.
func (pw *PcapWriter) Flush() error {
	if err := pw.w.Flush(); err != nil {
		return fmt.Errorf("запись pcap: %w", err)
	}
	return nil
}

// Written — записано байт (с заголовком файла).
func (pw *PcapWriter) Written() int64 { return pw.n }

func (pw *PcapWriter) write(b []byte) error {
	n, err := pw.w.Write(b)
	pw.n += int64(n)
	if err != nil {
		return fmt.Errorf("запись pcap: %w", err)
	}
	return nil
}
