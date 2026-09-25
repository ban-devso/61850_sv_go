package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// LinkTypeEthernet — единственный поддерживаемый linktype; кадры других
// интерфейсов пропускаются и учитываются в Stats.Skipped.
const LinkTypeEthernet = 1

// FCSUnknown — наличие FCS в кадре неизвестно (классический pcap без флага
// FCS в linktype, pcapng без if_fcslen).
const FCSUnknown = -1

// Ошибки чтения.
var (
	// ErrBadHeader — нераспознанный или повреждённый заголовок файла.
	ErrBadHeader = errors.New("повреждённый заголовок дампа")
	// ErrTruncated — запись кадра обрезана (конец файла внутри записи).
	ErrTruncated = errors.New("обрезанная запись кадра")
	// ErrBadRecord — повреждённая запись или блок: недопустимая длина,
	// ссылка на несуществующий интерфейс pcapng и т. п.
	ErrBadRecord = errors.New("повреждённая запись кадра")
)

// FrameError — ошибка чтения конкретного кадра.
type FrameError struct {
	Num uint64 // номер кадра, на котором произошла ошибка
	Err error
}

func (e *FrameError) Error() string {
	return fmt.Sprintf("кадр %d: %v", e.Num, e.Err)
}

func (e *FrameError) Unwrap() error { return e.Err }

// SourceError — ошибка источника при слиянии (Merger).
type SourceError struct {
	Source int // индекс источника в NewMerger
	Err    error
}

func (e *SourceError) Error() string {
	return fmt.Sprintf("источник %d: %v", e.Source, e.Err)
}

func (e *SourceError) Unwrap() error { return e.Err }

// Frame — прочитанный кадр.
type Frame struct {
	// Num — номер кадра в файле с 1, как в Wireshark (с учётом пропущенных
	// кадров других linktype).
	Num uint64
	// TS — метка времени, нс Unix.
	TS int64
	// Data — байты кадра; действительны до следующего вызова Next.
	Data []byte
	// OrigLen — исходная длина кадра на проводе.
	OrigLen int
	// FCSLen — длина FCS в конце Data (0 или 4) либо FCSUnknown.
	FCSLen int
	// Iface — индекс интерфейса pcapng (0 для pcap).
	Iface int
	// Source — индекс источника при слиянии (Merger), иначе 0.
	Source int
	// Offset — смещение записи кадра в файле: заголовка записи pcap или
	// начала блока pcapng (для OpenAt).
	Offset int64
}

// Position — позиция кадра в файле: смещение записи и номер кадра.
// С неё OpenAt начинает чтение.
type Position struct {
	Offset int64
	Num    uint64
}

// Position возвращает позицию кадра для OpenAt.
func (f *Frame) Position() Position { return Position{Offset: f.Offset, Num: f.Num} }

// Stats — счётчики чтения.
type Stats struct {
	Frames    uint64 // выдано кадров Ethernet
	Skipped   uint64 // пропущено кадров других linktype
	BytesRead int64  // прочитано байт файла (для прогресса)
	// Backwards — кадров Ethernet с меткой меньше, чем у предыдущего
	// кадра Ethernet того же файла; порядок таких кадров не меняется.
	Backwards uint64
}

// Source — источник кадров. Next возвращает io.EOF по окончании.
type Source interface {
	Next(f *Frame) error
	Stats() Stats
}

// Each читает src до конца, вызывая fn для каждого кадра, и проверяет ctx
// не реже чем раз в 4096 кадров. io.EOF не считается ошибкой.
func Each(ctx context.Context, src Source, fn func(*Frame) error) error {
	var f Frame
	for n := 0; ; n++ {
		if n%eachCtxEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		err := src.Next(&f)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(&f); err != nil {
			return err
		}
	}
}

// eachCtxEvery — как часто (в кадрах) Each проверяет ctx.
const eachCtxEvery = 4096
