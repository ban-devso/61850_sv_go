package capture

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
)

// ErrNotSeekable — файл нельзя читать с середины: формат не снят
// (Reader.Format) или в pcapng больше одной секции (у каждой свой список
// интерфейсов).
var ErrNotSeekable = errors.New("чтение дампа с середины не поддерживается")

// Format — параметры формата открытого дампа: всё, что Reader узнаёт из
// заголовка файла и блоков интерфейсов pcapng. По нему OpenAt читает файл
// с позиции кадра, не перечитывая начало.
type Format struct {
	pcapng   bool
	order    byteOrder
	tsMul    int64
	pcapLink uint32
	pcapFCS  int
	ifaces   []ngIface
	sections int
	valid    bool
}

// Format возвращает снимок формата. Для pcapng список интерфейсов — на
// момент вызова, поэтому снимать его нужно после чтения файла (блоки IDB
// могут идти и после первых кадров).
func (r *Reader) Format() Format {
	return Format{
		pcapng:   r.pcapng,
		order:    r.order,
		tsMul:    r.tsMul,
		pcapLink: r.pcapLink,
		pcapFCS:  r.pcapFCS,
		ifaces:   slices.Clone(r.ifaces),
		sections: r.sections,
		valid:    true,
	}
}

// Seekable сообщает, можно ли читать файл с середины: pcap или pcapng
// с одной секцией.
func (f *Format) Seekable() bool {
	return f.valid && (!f.pcapng || f.sections <= 1)
}

// OpenAt открывает дамп формата format и начинает чтение с позиции pos
// (Frame.Position кадра того же файла): первым будет прочитан этот кадр
// с тем же номером. Заголовок файла не читается.
func OpenAt(path string, format Format, pos Position) (*File, error) {
	if !format.Seekable() {
		return nil, ErrNotSeekable
	}
	if pos.Offset < 0 || pos.Num == 0 {
		return nil, fmt.Errorf("открытие дампа: неверная позиция %+v", pos)
	}
	fh, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("открытие дампа: %w", err)
	}
	st, err := fh.Stat()
	if err == nil && pos.Offset > st.Size() {
		err = fmt.Errorf("смещение %d за концом файла (%d байт)", pos.Offset, st.Size())
	}
	if err == nil {
		_, err = fh.Seek(pos.Offset, io.SeekStart)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("открытие дампа: %w", err), fh.Close())
	}
	rd := &Reader{
		lastTS:   math.MinInt64,
		order:    format.order,
		pcapng:   format.pcapng,
		tsMul:    format.tsMul,
		pcapLink: format.pcapLink,
		pcapFCS:  format.pcapFCS,
		ifaces:   slices.Clone(format.ifaces),
		sections: format.sections,
		num:      pos.Num - 1,
		base:     pos.Offset,
	}
	rd.cnt.r = fh
	rd.br = bufio.NewReaderSize(&rd.cnt, readBufSize)
	return &File{Reader: rd, f: fh, size: st.Size()}, nil
}
