package report

import (
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// SchemaVersion — версия схемы JSON отчёта (поле schema_version).
// Увеличивается при несовместимом изменении: переименование или удаление
// поля, смена типа или единиц. Новые поля версию не меняют.
const SchemaVersion = "1"

// ToolName — имя инструмента в шапке отчёта.
const ToolName = "svanalyzer"

// Options — параметры построения отчёта.
type Options struct {
	// Location — пояс человекочитаемых времён и смещения в RFC 3339;
	// nil — локальный пояс машины [PLAN, открытые решения].
	Location *time.Location
	// Vendor — производитель по MAC (internal/oui); nil или "" — не известен.
	Vendor func(mac [6]byte) string
	// Version — версия инструмента.
	Version string
	// AnalyzedAt — начало анализа; нулевое — момент Build.
	AnalyzedAt time.Time
	// Duration — время работы анализа.
	Duration time.Duration
	// Inputs — пути и размеры входных файлов, по индексу Result.Files.
	Inputs []Input
	// CSVComma — разделитель CSV; 0 — «;» (Excel в русской локали).
	CSVComma rune
}

// Input — входной файл: путь, как его указал пользователь, и размер.
type Input struct {
	Path string
	Size int64
}

// Tool — сведения об инструменте.
type Tool struct {
	Name    string
	Version string
}

// Report — модель результата анализа для JSON, xlsx, CSV и web. Строится
// Build из analysis.Result; события не копируются, а выдаются по одному
// (Event, Events), так как их может быть до Config.MaxEvents.
type Report struct {
	SchemaVersion string
	Tool          Tool
	AnalyzedAt    Time
	Duration      time.Duration
	// Zone — пояс всех времён отчёта (в момент начала захвата).
	Zone    Zone
	Files   []File
	Streams []Stream
	Counts  Counts
	// Overflow — события сверх Config.MaxEvents не сохранены: список
	// событий неполон, Counts — полные.
	Overflow bool

	res   *analysis.Result
	loc   *time.Location
	opts  Options
	index map[streamRef]int // поток и источник → индекс в Streams
}

// streamRef — ключ потока в Report.index.
type streamRef struct {
	key analysis.StreamKey
	src analysis.Source
}

// File — входной файл.
type File struct {
	Index    int
	Name     string // имя файла (по нему видно интерфейс eth0/eth1/prp0)
	Path     string
	Size     int64
	Frames   uint64 // кадров Ethernet
	SVFrames uint64 // из них SV
	// First и Last — метки первого и последнего кадра файла.
	First, Last Time
	// Backwards — кадров с меткой меньше, чем у предыдущего.
	Backwards uint64
	// TimeBack — событий CAPTURE_TIME_BACK, MaxBack — наибольший откат метки.
	TimeBack uint64
	MaxBack  time.Duration
	// CaptureClusters — потерь захвата (окон совпадения разрывов потоков),
	// CaptureLosses — событий CAPTURE_LOSS в них; CaptureStartArtifact —
	// потеря в первые Config.StartArtifact файла.
	CaptureClusters      uint64
	CaptureLosses        uint64
	CaptureStartArtifact bool
	// Role — роль файла по имени интерфейса: LAN A, LAN B, выход LRE
	// [PLAN, уточнения п. 17, 19].
	Role analysis.IfaceRole

	fi *analysis.FileInfo
}

// Build строит отчёт по результату анализа. res не копируется и не должен
// меняться, пока используется отчёт.
func Build(res *analysis.Result, opts Options) *Report {
	loc := opts.Location
	if loc == nil {
		loc = time.Local
	}
	at := opts.AnalyzedAt
	if at.IsZero() {
		at = time.Now()
	}
	r := &Report{
		SchemaVersion: SchemaVersion,
		Tool:          Tool{Name: ToolName, Version: opts.Version},
		AnalyzedAt:    newTime(at.UnixNano(), loc),
		Duration:      opts.Duration,
		Counts:        newCounts(res),
		Overflow:      res.Overflow,
		res:           res,
		loc:           loc,
		opts:          opts,
	}
	ref := at.UnixNano()
	if len(res.Files) > 0 && res.Files[0].FirstTS != 0 {
		ref = res.Files[0].FirstTS
	}
	r.Zone = newZone(loc, ref)
	r.Files = r.buildFiles()
	r.Streams = r.buildStreams()
	r.countStreamEvents()
	return r
}

func (r *Report) buildFiles() []File {
	out := make([]File, len(r.res.Files))
	for i := range r.res.Files {
		fi := &r.res.Files[i]
		f := File{
			Index: i, Name: fi.Name,
			Frames: fi.Frames, SVFrames: fi.SVFrames,
			First: r.time(fi.FirstTS), Last: r.time(fi.LastTS),
			Backwards: fi.Backwards,
			TimeBack:  fi.Timing.TimeBack, MaxBack: time.Duration(fi.Timing.MaxBack),
			CaptureClusters: fi.Capture.Clusters, CaptureLosses: fi.Capture.Losses,
			CaptureStartArtifact: fi.Capture.StartArtifact,
			Role:                 fi.Role,
			fi:                   fi,
		}
		if i < len(r.opts.Inputs) {
			f.Path, f.Size = r.opts.Inputs[i].Path, r.opts.Inputs[i].Size
		}
		out[i] = f
	}
	return out
}

// countStreamEvents считает сохранённые события по потокам.
func (r *Report) countStreamEvents() {
	for i := range r.res.Events {
		ev := &r.res.Events[i]
		k, ok := r.streamIndex(ev)
		if !ok {
			continue
		}
		c := &r.Streams[k].Events
		switch ev.Severity {
		case analysis.Error:
			c.E += uint64(ev.Count)
		case analysis.Warning:
			c.W += uint64(ev.Count)
		default:
			c.I += uint64(ev.Count)
		}
	}
}

// streamIndex — индекс потока события в Streams; false — событие файла.
func (r *Report) streamIndex(ev *analysis.Event) (int, bool) {
	if ev.Stream.SvID == "" {
		return 0, false
	}
	k, ok := r.index[streamRef{ev.Stream, ev.Source}]
	return k, ok
}

// source — источник наблюдения с именем файла.
func (r *Report) source(file int, lan analysis.LAN) Source {
	s := Source{File: file, LAN: lan.String()}
	if file >= 0 && file < len(r.res.Files) {
		s.FileName = r.res.Files[file].Name
	}
	return s
}

func (r *Report) time(ns int64) Time { return newTime(ns, r.loc) }

func (r *Report) vendor(mac [6]byte) string {
	if r.opts.Vendor == nil {
		return ""
	}
	return r.opts.Vendor(mac)
}

// Location — пояс отчёта.
func (r *Report) Location() *time.Location { return r.loc }

// Source — источник наблюдения: файл и сеть PRP.
type Source struct {
	// File — индекс файла; analysis.CombinedFile (−1) — объединённый поток
	// A+B, собранный из нескольких файлов.
	File     int
	FileName string // "" у объединённого потока
	// LAN — "none" (кадры без RCT), "A", "B", "other" (LanId не A/B), "A+B".
	LAN string
}

// Combined сообщает, что это объединённый поток LAN A+B.
func (s Source) Combined() bool { return s.File == analysis.CombinedFile }

// String — «eth0.pcap, LAN A», «prp0.pcap» (без RCT), «LAN A+B».
func (s Source) String() string {
	switch {
	case s.Combined():
		return "LAN " + s.LAN
	case s.LAN == analysis.LANNone.String():
		return s.FileName
	default:
		return s.FileName + ", LAN " + s.LAN
	}
}

// MAC — MAC-адрес.
type MAC [6]byte

// String — «9c:d3:32:00:ab:01».
func (m MAC) String() string {
	const hex = "0123456789abcdef"
	var b [17]byte
	for i, v := range m {
		if i > 0 {
			b[3*i-1] = ':'
		}
		b[3*i], b[3*i+1] = hex[v>>4], hex[v&0xF]
	}
	return string(b[:])
}

// APPID — идентификатор приложения SV.
type APPID uint16

// String — «0x4000».
func (a APPID) String() string {
	const hex = "0123456789ABCDEF"
	b := [6]byte{'0', 'x', hex[a>>12], hex[a>>8&0xF], hex[a>>4&0xF], hex[a&0xF]}
	return string(b[:])
}
