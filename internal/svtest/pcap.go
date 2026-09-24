package svtest

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Параметры дампов по умолчанию — как на реальных дампах [05, 11.1].
const (
	defaultSnaplen  = 262144
	linkTypeEther   = 1
	defaultTSResol  = 6
	maxDecimalResol = 9 // точнее наносекунды метки Packet.TS не хранят
)

// PcapOptions — параметры записи классического pcap.
type PcapOptions struct {
	Nanosecond bool   // метки в нс (magic 0xA1B23C4D), иначе мкс
	Snaplen    uint32 // 0 — 262144, как на реальных дампах
	LinkType   uint32 // 0 — Ethernet (1)
}

// WritePcap пишет кадры в классический pcap через pcapgo.
//
// Кадры длиннее Snaplen обрезаются, исходная длина сохраняется.
func WritePcap(w io.Writer, pkts []Packet, opts PcapOptions) error {
	snaplen := opts.Snaplen
	if snaplen == 0 {
		snaplen = defaultSnaplen
	}
	linkType := opts.LinkType
	if linkType == 0 {
		linkType = linkTypeEther
	}
	bw := bufio.NewWriter(w)
	var pw *pcapgo.Writer
	if opts.Nanosecond {
		pw = pcapgo.NewWriterNanos(bw)
	} else {
		pw = pcapgo.NewWriter(bw)
	}
	if err := pw.WriteFileHeader(snaplen, layers.LinkType(linkType)); err != nil {
		return fmt.Errorf("запись заголовка pcap: %w", err)
	}
	for i := range pkts {
		p := &pkts[i]
		data := p.Data[:min(len(p.Data), int(snaplen))]
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(0, p.TS),
			CaptureLength: len(data),
			Length:        len(p.Data),
		}
		if err := pw.WritePacket(ci, data); err != nil {
			return fmt.Errorf("запись кадра %d: %w", i+1, err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("запись pcap: %w", err)
	}
	return nil
}

// NgInterface — описание интерфейса pcapng.
type NgInterface struct {
	Name     string
	LinkType uint16 // 0 — Ethernet (1)
	// TSResolution — if_tsresol: 6 — мкс, 9 — нс (0 — 6).
	TSResolution uint8
}

// Блоки и опции pcapng.
const (
	ngBlockSHB       = 0x0A0D0D0A
	ngBlockIDB       = 0x00000001
	ngBlockEPB       = 0x00000006
	ngByteOrderMagic = 0x1A2B3C4D
	ngOptEnd         = 0
	ngOptIfName      = 2
	ngOptIfTSResol   = 9
)

var errNgInterface = errors.New("нет интерфейса pcapng")

// WritePcapNG пишет кадры в pcapng через pcapgo; Packet.Iface — индекс
// в ifaces (пустой срез — один интерфейс Ethernet в мкс).
//
// pcapgo.NgWriter всегда записывает if_tsresol = 9, поэтому блоки SHB, IDB
// и EPB собираются здесь (little-endian); результат читается pcapgo.NgReader.
// Поддерживаются десятичные if_tsresol 0…9.
func WritePcapNG(w io.Writer, pkts []Packet, ifaces []NgInterface) error {
	ifaces = slices.Clone(ifaces)
	if len(ifaces) == 0 {
		ifaces = []NgInterface{{}}
	}
	div := make([]int64, len(ifaces))
	for i := range ifaces {
		if ifaces[i].TSResolution == 0 {
			ifaces[i].TSResolution = defaultTSResol
		}
		if ifaces[i].TSResolution > maxDecimalResol {
			return fmt.Errorf("интерфейс %d: if_tsresol %d не поддерживается",
				i, ifaces[i].TSResolution)
		}
		div[i] = 1
		for range maxDecimalResol - ifaces[i].TSResolution {
			div[i] *= 10
		}
	}

	nw := ngWriter{w: bufio.NewWriter(w)}
	nw.sectionHeader()
	for i := range ifaces {
		nw.interfaceDescription(&ifaces[i])
	}
	for i := range pkts {
		p := &pkts[i]
		if p.Iface < 0 || p.Iface >= len(ifaces) {
			return fmt.Errorf("кадр %d: %w %d", i+1, errNgInterface, p.Iface)
		}
		nw.enhancedPacket(p, uint64(p.TS/div[p.Iface])) //nolint:gosec // метки после 1970 г.
	}
	if nw.err != nil {
		return fmt.Errorf("запись pcapng: %w", nw.err)
	}
	if err := nw.w.Flush(); err != nil {
		return fmt.Errorf("запись pcapng: %w", err)
	}
	return nil
}

// ngWriter собирает блоки pcapng; первая ошибка записи запоминается.
type ngWriter struct {
	w   *bufio.Writer
	buf []byte
	err error
}

// block записывает блок: тип, общая длина, тело (выровнено до 4), длина.
func (nw *ngWriter) block(typ uint32, body []byte) {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	total := uint32(len(body) + 12) //nolint:gosec // блок меньше 4 ГБ
	b := binary.LittleEndian.AppendUint32(nw.buf[:0], typ)
	b = binary.LittleEndian.AppendUint32(b, total)
	b = append(b, body...)
	b = binary.LittleEndian.AppendUint32(b, total)
	nw.buf = b[:0]
	if nw.err == nil {
		_, nw.err = nw.w.Write(b)
	}
}

func (nw *ngWriter) sectionHeader() {
	body := binary.LittleEndian.AppendUint32(nil, ngByteOrderMagic)
	body = binary.LittleEndian.AppendUint16(body, 1) // версия 1.0
	body = binary.LittleEndian.AppendUint16(body, 0)
	body = binary.LittleEndian.AppendUint64(body, ^uint64(0)) // длина секции не задана
	nw.block(ngBlockSHB, body)
}

func (nw *ngWriter) interfaceDescription(intf *NgInterface) {
	linkType := intf.LinkType
	if linkType == 0 {
		linkType = linkTypeEther
	}
	body := binary.LittleEndian.AppendUint16(nil, linkType)
	body = binary.LittleEndian.AppendUint16(body, 0)
	body = binary.LittleEndian.AppendUint32(body, defaultSnaplen)
	if intf.Name != "" {
		body = appendNgOption(body, ngOptIfName, []byte(intf.Name))
	}
	body = appendNgOption(body, ngOptIfTSResol, []byte{intf.TSResolution})
	body = appendNgOption(body, ngOptEnd, nil)
	nw.block(ngBlockIDB, body)
}

func (nw *ngWriter) enhancedPacket(p *Packet, ts uint64) {
	n := uint32(len(p.Data))                                       //nolint:gosec // кадр меньше 4 ГБ
	body := binary.LittleEndian.AppendUint32(nil, uint32(p.Iface)) //nolint:gosec // проверен вызывающим
	body = binary.LittleEndian.AppendUint32(body, uint32(ts>>32))
	body = binary.LittleEndian.AppendUint32(body, uint32(ts&0xFFFF_FFFF))
	body = binary.LittleEndian.AppendUint32(body, n)
	body = binary.LittleEndian.AppendUint32(body, n)
	body = append(body, p.Data...)
	nw.block(ngBlockEPB, body)
}

// appendNgOption дописывает опцию pcapng: код, длина, значение с выравниванием.
func appendNgOption(dst []byte, code uint16, val []byte) []byte {
	dst = binary.LittleEndian.AppendUint16(dst, code)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(val)&0xFFFF))
	dst = append(dst, val...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

// TempPcap пишет кадры во временный pcap (мкс) и возвращает путь к нему.
func TempPcap(tb testing.TB, name string, pkts []Packet) string {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), name)
	f, err := os.Create(path) //nolint:gosec // путь во временном каталоге теста
	if err != nil {
		tb.Fatalf("создание %s: %v", path, err)
	}
	if err := errors.Join(WritePcap(f, pkts, PcapOptions{}), f.Close()); err != nil {
		tb.Fatalf("запись %s: %v", path, err)
	}
	return path
}
