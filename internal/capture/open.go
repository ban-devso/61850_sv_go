package capture

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// File — Reader поверх открытого файла дампа; закрывается Close.
type File struct {
	*Reader
	f    *os.File
	size int64
}

// Open открывает дамп и читает его заголовок.
func Open(path string) (*File, error) {
	fh, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("открытие дампа: %w", err)
	}
	st, err := fh.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("открытие дампа: %w", err), fh.Close())
	}
	r, err := NewReader(fh)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", path, err), fh.Close())
	}
	return &File{Reader: r, f: fh, size: st.Size()}, nil
}

// Size возвращает размер файла в байтах (для прогресса вместе с
// Stats.BytesRead).
func (f *File) Size() int64 { return f.size }

// Close закрывает файл.
func (f *File) Close() error { return f.f.Close() }
