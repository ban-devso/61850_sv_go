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
}

// Stats — счётчики чтения.
type Stats struct {
	Frames    uint64 // выдано кадров Ethernet
	Skipped   uint64 // пропущено кадров других linktype
	BytesRead int64  // прочитано байт файла (для прогресса)
}

// Source — источник кадров. Next возвращает io.EOF по окончании.
type Source interface {
	Next(f *Frame) error
	Stats() Stats
}

// Reader читает pcap (оба порядка байт, мкс и нс) и pcapng (несколько
// интерфейсов со своим linktype и разрешением времени) потоково.
type Reader struct {
	// заполняется реализацией
	_ struct{}
}

// NewReader определяет формат по magic и читает заголовок файла.
func NewReader(r io.Reader) (*Reader, error) {
	return nil, errors.New("capture: NewReader не реализован")
}

// Next читает следующий кадр Ethernet в f. Возвращает io.EOF в конце файла,
// *FrameError при обрезанной или повреждённой записи.
func (r *Reader) Next(f *Frame) error {
	return errors.New("capture: Next не реализован")
}

// Stats возвращает счётчики чтения.
func (r *Reader) Stats() Stats { return Stats{} }

// Merger сливает несколько источников по времени (k-way merge). Порядок
// кадров внутри источника сохраняется, даже если метки идут назад. При
// равных метках раньше выдаётся кадр источника с меньшим индексом.
type Merger struct {
	_ struct{}
}

// NewMerger создаёт слияние; индекс источника в srcs попадает в Frame.Source.
func NewMerger(srcs ...Source) *Merger {
	return &Merger{}
}

// Next выдаёт следующий по времени кадр; io.EOF — все источники исчерпаны.
func (m *Merger) Next(f *Frame) error {
	return errors.New("capture: Merger.Next не реализован")
}

// Stats возвращает сумму счётчиков источников.
func (m *Merger) Stats() Stats { return Stats{} }

// Each читает src до конца, вызывая fn для каждого кадра, и проверяет ctx
// не реже чем раз в 4096 кадров. io.EOF не считается ошибкой.
func Each(ctx context.Context, src Source, fn func(*Frame) error) error {
	return errors.New("capture: Each не реализован")
}
