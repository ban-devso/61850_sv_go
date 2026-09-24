package svtest

import "time"

// Epoch — граница секунды по умолчанию для синтетических потоков
// (2022-11-01 00:00:00 UTC), в нс Unix.
const Epoch int64 = 1667260800_000000000

// StreamConfig задаёт синтетический поток.
//
// Время отсчёта с абсолютным номером k (от начала потока):
//
//	t(k) = Epoch + (StartSmpCnt + k)·1e9/Rate + Delay
//
// Кадр несёт NoASDU отсчётов подряд и получает время своего последнего
// отсчёта плюс джиттер. Поэтому фаза smpCnt = 0 относительно часов захвата
// φ = Delay mod 1 с [05, 11.5]; smpCnt = (StartSmpCnt + k) mod Rate.
type StreamConfig struct {
	SvID     string
	Src, Dst MAC // нулевой Dst — DstMAC, нулевой Src — SrcMAC
	APPID    uint16
	VLANs    []VLAN

	Rate     int // отсчётов в секунду
	NoASDU   int // ASDU в кадре
	Channels int // каналов в seqData
	SmpSynch uint8
	ConfRev  uint32

	Epoch       int64 // 0 — константа Epoch
	StartSmpCnt int
	Delay       time.Duration // задержка MU + сети, определяет φ
	// Frames — число кадров потока (без учёта дефектов).
	Frames int
	// Jitter — амплитуда равномерного джиттера метки кадра ±Jitter;
	// метки внутри потока остаются неубывающими.
	Jitter time.Duration
	Seed   int64

	// PRP — дублирование по LAN; nil — кадры без RCT.
	PRP *PRPConfig
	// Template — шаблон кадра (поля, которые StreamConfig не задаёт:
	// Simulate, HSR, FCS, Padding, опциональные поля ASDU). ASDUs шаблона
	// игнорируются, кроме первого: он служит шаблоном каждого ASDU.
	Template *Frame
}

// PRPConfig задаёт трейлер RCT потока.
type PRPConfig struct {
	Lans     []uint8 // например {LanA} для eth0 или {LanA, LanB}
	SeqStart uint16
	// LanSkew — задержка копии LAN B относительно LAN A.
	LanSkew time.Duration
}

// DefectKind — вид внедряемого дефекта.
type DefectKind uint8

// Виды дефектов. At — индекс кадра потока (с 0) до внедрения дефектов.
const (
	// DefectLoss — кадры [At, At+N) отправлены (SeqNr израсходован),
	// но потеряны в сети; при Lan ≠ 0 — только в этой LAN.
	DefectLoss DefectKind = iota + 1
	// DefectPause — MU не публикует отсчёты в течение Dur начиная с кадра At:
	// smpCnt идёт дальше по времени, SeqNr не расходуется [05, 11.3].
	DefectPause
	// DefectDuplicate — кадр At повторён через Dur (по умолчанию 27 мкс)
	// с тем же SeqNr.
	DefectDuplicate
	// DefectReorder — кадры At и At+1 меняются местами (метки остаются по порядку).
	DefectReorder
	// DefectSmpCntBack — начиная с кадра At smpCnt уменьшается на N
	// (N = 0 и Value ≥ 0 — перезапуск MU: smpCnt становится Value).
	DefectSmpCntBack
	// DefectSmpSynch — начиная с кадра At smpSynch = Value.
	DefectSmpSynch
	// DefectConfRev — начиная с кадра At confRev = Value.
	DefectConfRev
	// DefectTimeBack — метка кадра At уменьшена на Dur (часы захвата).
	DefectTimeBack
	// DefectPhaseShift — начиная с кадра At Delay увеличивается на Dur.
	DefectPhaseShift
)

// Defect — дефект, внедряемый в поток.
type Defect struct {
	Kind  DefectKind
	At    int
	N     int
	Value int
	Dur   time.Duration
	Lan   uint8
}

// Packet — кадр, готовый к записи в дамп.
type Packet struct {
	TS    int64 // нс Unix
	Data  []byte
	Iface int    // интерфейс pcapng
	Lan   uint8  // LAN копии (0 — без PRP)
	Seq   uint16 // PRP SeqNr
	// Stream — индекс потока в Mix; Index — индекс кадра потока до дефектов.
	Stream, Index int
}

// Generate строит кадры потока с внедрёнными дефектами, упорядоченные по времени.
func Generate(cfg StreamConfig, defects ...Defect) []Packet {
	panic("svtest: Generate не реализован")
}

// Mix объединяет потоки в один захват, сортируя кадры по времени (устойчиво),
// и проставляет Packet.Stream.
func Mix(streams ...[]Packet) []Packet {
	panic("svtest: Mix не реализован")
}

// DropWindow удаляет все кадры с меткой в [from, from+dur) — потеря на стороне
// захвата у всех потоков сразу [05, 11.4].
func DropWindow(pkts []Packet, from int64, dur time.Duration) []Packet {
	panic("svtest: DropWindow не реализован")
}

// FilterLan оставляет копии одной LAN (файл eth0 или eth1).
func FilterLan(pkts []Packet, lan uint8) []Packet {
	panic("svtest: FilterLan не реализован")
}

// ToLRE имитирует выход LRE (prp0): одна копия каждого кадра, RCT снят.
func ToLRE(pkts []Packet) []Packet {
	panic("svtest: ToLRE не реализован")
}
