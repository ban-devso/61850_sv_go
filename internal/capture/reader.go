package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Magic классического pcap в порядке байт файла, прочитанный как LE.
const (
	magicMicro   = 0xA1B2C3D4 // мкс
	magicNano    = 0xA1B23C4D // нс
	magicMicroBE = 0xD4C3B2A1
	magicNanoBE  = 0x4D3CB2A1
)

const (
	pcapHdrLen = 24
	pcapRecLen = 16

	// pcapLinkMask выделяет linktype из поля заголовка pcap; биты 28–31 —
	// флаг и длина FCS (draft-ietf-opsawg-pcap, «LinkType and additional
	// information»), как в tools/pyref/svscan.py.
	pcapLinkMask = 0x0FFFFFFF
	pcapFCSFlag  = 1 << 28

	// readBufSize — буфер чтения: запись со snaplen 262144 [05, 11.1]
	// помещается целиком и отдаётся без копирования.
	readBufSize = 1 << 19

	// maxRecordLen — предел длины записи или блока; большее значение
	// считается порчей файла (защита от огромных аллокаций).
	maxRecordLen = 1 << 26
)

// Reader читает pcap (оба порядка байт, мкс и нс) и pcapng (несколько
// интерфейсов со своим linktype и разрешением времени) потоково.
//
// Разбор собственный, а не pcapgo: pcapgo.Reader теряет биты FCS поля
// linktype (layers.LinkType — uint16), NgReader не отдаёт if_fcslen,
// а для номеров кадров и ошибок нужен полный контроль над записями.
type Reader struct {
	cnt     countingReader
	br      *bufio.Reader
	pending int    // отданные, но ещё не снятые с br байты
	buf     []byte // запасной буфер для записей больше readBufSize
	order   byteOrder
	pcapng  bool
	err     error // липкая ошибка: после неё Next возвращает её же

	// pcap
	tsMul    int64 // множитель долей секунды до нс
	pcapLink uint32
	pcapFCS  int

	// pcapng
	ifaces []ngIface

	num    uint64 // номер последней прочитанной записи кадра
	lastTS int64
	stats  Stats
	// base — смещение в файле, с которого читает cnt (OpenAt), иначе 0.
	base int64
	// sections — прочитано секций pcapng (SHB).
	sections int
}

// NewReader определяет формат по magic и читает заголовок файла.
func NewReader(r io.Reader) (*Reader, error) {
	rd := &Reader{lastTS: math.MinInt64}
	rd.cnt.r = r
	rd.br = bufio.NewReaderSize(&rd.cnt, readBufSize)

	magic, err := rd.br.Peek(4)
	if err != nil {
		return nil, headerErr(err, "файл короче magic")
	}
	switch m := binary.LittleEndian.Uint32(magic); m {
	case blockSHB:
		rd.pcapng = true
		err = rd.readSHB(true)
	case magicMicro, magicNano, magicMicroBE, magicNanoBE:
		err = rd.readPcapHeader(m)
	default:
		err = fmt.Errorf("%w: неизвестный magic %08x", ErrBadHeader, m)
	}
	if err != nil {
		return nil, err
	}
	return rd, nil
}

// headerErr приводит ошибку чтения заголовка к ErrBadHeader, если файл
// просто кончился; прочие ошибки ввода-вывода возвращаются как есть.
func headerErr(err error, what string) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: %s", ErrBadHeader, what)
	}
	return fmt.Errorf("чтение заголовка: %w", err)
}

func (r *Reader) readPcapHeader(magic uint32) error {
	r.order = magic == magicMicroBE || magic == magicNanoBE
	r.tsMul = 1000
	if magic == magicNano || magic == magicNanoBE {
		r.tsMul = 1
	}
	h, err := r.take(pcapHdrLen)
	if err != nil {
		return headerErr(err, "обрезан заголовок pcap")
	}
	if major := r.order.u16(h[4:]); major != 2 {
		return fmt.Errorf("%w: версия pcap %d", ErrBadHeader, major)
	}
	lt := r.order.u32(h[20:])
	r.pcapLink = lt & pcapLinkMask
	r.pcapFCS = FCSUnknown
	if lt&pcapFCSFlag != 0 {
		r.pcapFCS = int(lt>>29) * 2 // длина в 16-битных словах
	}
	return nil
}

// Next читает следующий кадр Ethernet в f. Возвращает io.EOF в конце файла,
// *FrameError при обрезанной или повреждённой записи.
func (r *Reader) Next(f *Frame) error {
	if r.err != nil {
		return r.err
	}
	for {
		var (
			ok  bool
			err error
		)
		off := r.pos()
		if r.pcapng {
			ok, err = r.nextNg(f)
		} else {
			ok, err = r.nextPcap(f)
		}
		if err != nil {
			r.err = err
			return err
		}
		if !ok {
			continue
		}
		f.Offset = off
		r.stats.Frames++
		if f.TS < r.lastTS {
			r.stats.Backwards++
		}
		r.lastTS = f.TS
		return nil
	}
}

// Stats возвращает счётчики чтения.
func (r *Reader) Stats() Stats {
	s := r.stats
	s.BytesRead = r.consumed()
	return s
}

// consumed — байт, отданных читателем с начала чтения (с base).
func (r *Reader) consumed() int64 {
	return r.cnt.n - int64(r.br.Buffered()) + int64(r.pending)
}

// pos — смещение в файле следующей записи или блока.
func (r *Reader) pos() int64 { return r.base + r.consumed() }

// nextPcap читает запись pcap; ok = false — кадр пропущен (не Ethernet).
func (r *Reader) nextPcap(f *Frame) (ok bool, err error) {
	h, err := r.peek(pcapRecLen)
	if err != nil {
		return false, r.recErr(err, len(h))
	}
	caplen := r.order.u32(h[8:])
	if caplen > maxRecordLen {
		return false, r.badRecord()
	}
	rec, err := r.take(pcapRecLen + int(caplen))
	if err != nil {
		return false, r.recErr(err, -1)
	}
	r.num++
	if r.pcapLink != LinkTypeEthernet {
		r.stats.Skipped++
		return false, nil
	}
	*f = Frame{
		Num:     r.num,
		TS:      int64(r.order.u32(rec[0:]))*1e9 + int64(r.order.u32(rec[4:]))*r.tsMul,
		Data:    rec[pcapRecLen:],
		OrigLen: int(r.order.u32(rec[12:])),
		FCSLen:  r.pcapFCS,
	}
	return true, nil
}

// recErr переводит ошибку чтения записи: конец файла ровно на границе
// записи (n == 0) — io.EOF, внутри записи — ErrTruncated.
func (r *Reader) recErr(err error, n int) error {
	if n == 0 && errors.Is(err, io.EOF) {
		return io.EOF
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = ErrTruncated
	}
	return &FrameError{Num: r.num + 1, Err: err}
}

func (r *Reader) badRecord() error {
	return &FrameError{Num: r.num + 1, Err: ErrBadRecord}
}

// release снимает с буфера байты, отданные предыдущим take. Байты уже
// в буфере, поэтому Discard не читает файл и на практике не ошибается.
func (r *Reader) release() error {
	if r.pending == 0 {
		return nil
	}
	_, err := r.br.Discard(r.pending)
	r.pending = 0
	return err
}

// peek возвращает n ≤ readBufSize байт, не снимая их с буфера.
func (r *Reader) peek(n int) ([]byte, error) {
	if err := r.release(); err != nil {
		return nil, err
	}
	return r.br.Peek(n)
}

// take возвращает следующие n байт; срез действителен до следующего
// peek/take. Если запись помещается в буфер чтения — без копирования.
func (r *Reader) take(n int) ([]byte, error) {
	if err := r.release(); err != nil {
		return nil, err
	}
	if n <= readBufSize {
		b, err := r.br.Peek(n)
		if err != nil {
			return b, err
		}
		r.pending = n
		return b, nil
	}
	if cap(r.buf) < n {
		r.buf = make([]byte, n)
	}
	m, err := io.ReadFull(r.br, r.buf[:n])
	return r.buf[:m], err
}

// countingReader считает байты, прочитанные из файла.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// byteOrder — порядок байт файла: true — big-endian.
type byteOrder bool

func (o byteOrder) u16(b []byte) uint16 {
	if o {
		return binary.BigEndian.Uint16(b)
	}
	return binary.LittleEndian.Uint16(b)
}

func (o byteOrder) u32(b []byte) uint32 {
	if o {
		return binary.BigEndian.Uint32(b)
	}
	return binary.LittleEndian.Uint32(b)
}

func (o byteOrder) u64(b []byte) uint64 {
	if o {
		return binary.BigEndian.Uint64(b)
	}
	return binary.LittleEndian.Uint64(b)
}
