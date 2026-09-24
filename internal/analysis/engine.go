package analysis

import (
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// NoVLAN — значение StreamKey.VID для кадров без тега 802.1Q.
const NoVLAN uint16 = 0xFFFF

// StreamKey — ключ потока (svID, src MAC, APPID, dst MAC, VLAN ID) [02, 3.2].
// SvID интернируется: одна строка на поток.
type StreamKey struct {
	SvID  string
	Src   [6]byte
	APPID uint16
	Dst   [6]byte
	VID   uint16 // NoVLAN — без тега
}

// LAN — сеть PRP, по которой пришёл кадр.
type LAN uint8

// Сети PRP.
const (
	LANNone  LAN = iota // кадр без RCT
	LANA                // LanId 0xA
	LANB                // LanId 0xB
	LANOther            // LanId не A/B
	LANAB               // объединённый поток A+B
)

// CombinedFile — Source.File объединённого потока A/B.
const CombinedFile = -1

// Source — источник наблюдения (файл, LanId) [PLAN 2.1]. Поток ведётся
// раздельно по каждому источнику и, при наличии пары A/B, в объединённом
// виде (File = CombinedFile, LAN = LANAB).
type Source struct {
	File int // индекс файла, как capture.Frame.Source
	LAN  LAN
}

// FileInfo — сведения о входном файле.
type FileInfo struct {
	Name string // имя файла (по нему определяется интерфейс eth0/eth1/prp0)
}

// RateSource — чем определена номинальная частота [02, 3.3].
type RateSource uint8

// Источники вывода частоты.
const (
	RateUnknown  RateSource = iota
	RateSmpRate             // поле smpRate с учётом smpMod
	RateWrap                // max smpCnt + 1 по стандартной таблице при переносе через 0
	RateInterval            // нестандартная: max smpCnt + 1, сверка по медиане dt
)

// StreamMetrics — метрики потока по одному источнику [02, 3.5 P0].
// Состав расширяется на этапе 2.6.
type StreamMetrics struct {
	Key    StreamKey
	Source Source
	Frames uint64
	ASDUs  uint64
	Rate   int
	RateBy RateSource
	NoASDU int
}

// Result — результат анализа.
type Result struct {
	Files   []FileInfo
	Streams []StreamMetrics
	Events  []Event
	// Counts — число событий по кодам (с учётом повторов), в том числе
	// сверх лимита.
	Counts [NumCodes]uint64
	// Overflow — события сверх Config.MaxEvents не сохранены.
	Overflow bool
}

// Engine ведёт потоковый анализ: кадры подаются по одному в порядке
// времени (после capture.Merge), результат — Finish.
type Engine struct{}

// NewEngine создаёт анализ для набора файлов одного захвата.
func NewEngine(cfg Config, files []FileInfo) *Engine {
	panic("analysis: NewEngine не реализован")
}

// Feed обрабатывает кадр. df == nil — кадр не SV (учитывается только
// время для CAPTURE_TIME_BACK и счётчики файла). Данные cf и df после
// возврата не используются.
func (e *Engine) Feed(cf *capture.Frame, df *decode.Frame) {
	panic("analysis: Engine.Feed не реализован")
}

// Finish завершает анализ: сбрасывает буферы прогрева и задержанные
// разрывы, считает межпотоковые метрики и возвращает результат.
func (e *Engine) Finish() *Result {
	panic("analysis: Engine.Finish не реализован")
}
