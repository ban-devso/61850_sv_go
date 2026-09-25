package analysis

import (
	"encoding/json"
	"math/bits"
)

// Severity — серьёзность события [02, 3.4].
type Severity uint8

// Серьёзность.
const (
	Info Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "I"
	case Warning:
		return "W"
	case Error:
		return "E"
	default:
		return "?"
	}
}

// Code — код события. Значения совпадают с [02, 3.4].
type Code uint8

// Коды событий P0 [02, 3.4].
const (
	CodeSVLengthBad     Code = iota + 1 // SV_LENGTH_BAD
	CodeASDUFieldSize                   // ASDU_FIELD_SIZE
	CodeNoASDUMismatch                  // NOASDU_MISMATCH
	CodeSmpCntRange                     // SMPCNT_RANGE
	CodeSmpCntGap                       // SMPCNT_GAP
	CodeSmpCntBack                      // SMPCNT_BACK
	CodeDuplicate                       // DUPLICATE
	CodeStreamLost                      // STREAM_LOST
	CodeWholeSecondSkip                 // WHOLE_SECOND_SKIP
	CodePublisherPause                  // PUBLISHER_PAUSE
	CodeCaptureLoss                     // CAPTURE_LOSS
	CodeCaptureTimeBack                 // CAPTURE_TIME_BACK
	CodeTimeJitter                      // TIME_JITTER
	CodeSyncChange                      // SYNC_CHANGE
	CodeSmpCnt0Phase                    // SMPCNT0_PHASE
	CodePRPLanMissing                   // PRP_LAN_MISSING
	CodePRPSeqGap                       // PRP_SEQ_GAP

	// Коды P1 [02, 3.4].
	CodeSmpSynchReserved  // SMPSYNCH_RESERVED
	CodeMUAsync           // MU_ASYNC
	CodeConfRevChange     // CONFREV_CHANGE
	CodeDatasetSizeChange // DATASET_SIZE_CHANGE
	CodeQuality           // QUALITY
	CodeSimulation        // SIMULATION
	CodeVLANMissing       // VLAN_MISSING
	CodeVLANPriority      // VLAN_PRIORITY
	CodeAPPIDRange        // APPID_RANGE
	CodeDstMACBad         // DST_MAC_BAD
	CodeSvIDConflict      // SVID_CONFLICT
	CodePRPWrongLAN       // PRP_WRONG_LAN
	CodePRPLSDUBad        // PRP_LSDU_BAD
	CodePRPDupLeak        // PRP_DUP_LEAK
	CodeHSRLSDUBad        // HSR_LSDU_BAD
	numCodes
)

// NumCodes — число кодов (для массивов счётчиков, индекс — Code).
const NumCodes = int(numCodes)

var codeInfo = [numCodes]struct {
	name string
	sev  Severity
}{
	CodeSVLengthBad:     {"SV_LENGTH_BAD", Error},
	CodeASDUFieldSize:   {"ASDU_FIELD_SIZE", Error},
	CodeNoASDUMismatch:  {"NOASDU_MISMATCH", Error},
	CodeSmpCntRange:     {"SMPCNT_RANGE", Error},
	CodeSmpCntGap:       {"SMPCNT_GAP", Error},
	CodeSmpCntBack:      {"SMPCNT_BACK", Error},
	CodeDuplicate:       {"DUPLICATE", Error},
	CodeStreamLost:      {"STREAM_LOST", Error},
	CodeWholeSecondSkip: {"WHOLE_SECOND_SKIP", Error},
	CodePublisherPause:  {"PUBLISHER_PAUSE", Error},
	CodeCaptureLoss:     {"CAPTURE_LOSS", Info},
	CodeCaptureTimeBack: {"CAPTURE_TIME_BACK", Warning},
	CodeTimeJitter:      {"TIME_JITTER", Warning},
	CodeSyncChange:      {"SYNC_CHANGE", Error},
	CodeSmpCnt0Phase:    {"SMPCNT0_PHASE", Warning}, // W или E по размаху
	CodePRPLanMissing:   {"PRP_LAN_MISSING", Error},
	CodePRPSeqGap:       {"PRP_SEQ_GAP", Warning},

	CodeSmpSynchReserved:  {"SMPSYNCH_RESERVED", Warning},
	CodeMUAsync:           {"MU_ASYNC", Error},
	CodeConfRevChange:     {"CONFREV_CHANGE", Warning},
	CodeDatasetSizeChange: {"DATASET_SIZE_CHANGE", Error},
	CodeQuality:           {"QUALITY", Warning},
	CodeSimulation:        {"SIMULATION", Warning},
	CodeVLANMissing:       {"VLAN_MISSING", Warning},
	CodeVLANPriority:      {"VLAN_PRIORITY", Info},
	CodeAPPIDRange:        {"APPID_RANGE", Warning},
	CodeDstMACBad:         {"DST_MAC_BAD", Warning}, // E, если адрес не групповой
	CodeSvIDConflict:      {"SVID_CONFLICT", Warning},
	CodePRPWrongLAN:       {"PRP_WRONG_LAN", Warning},
	CodePRPLSDUBad:        {"PRP_LSDU_BAD", Warning},
	CodePRPDupLeak:        {"PRP_DUP_LEAK", Warning},
	CodeHSRLSDUBad:        {"HSR_LSDU_BAD", Warning},
}

func (c Code) String() string {
	if c > 0 && c < numCodes {
		return codeInfo[c].name
	}
	return "UNKNOWN"
}

// DefaultSeverity — серьёзность кода по [02, 3.4]; для SMPCNT0_PHASE — W.
func (c Code) DefaultSeverity() Severity {
	if c > 0 && c < numCodes {
		return codeInfo[c].sev
	}
	return Info
}

// ParseCode возвращает код по имени из [02, 3.4].
func ParseCode(name string) (Code, bool) {
	for c := Code(1); c < numCodes; c++ {
		if codeInfo[c].name == name {
			return c, true
		}
	}
	return 0, false
}

// MarshalText — код строкой, как в [02, 3.4] (JSON, ключи map).
func (c Code) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// MarshalText — серьёзность строкой: "E", "W", "I".
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// EventFlags — уточнения события.
type EventFlags uint16

// Флаги событий.
const (
	// FlagStartArtifact — CAPTURE_LOSS в первые Config.StartArtifact файла.
	FlagStartArtifact EventFlags = 1 << iota
	// FlagSamplePeriodMultiple — расхождение φ кратно периоду отсчёта
	// (вероятен сдвиг smpCnt) [02, 3.4].
	FlagSamplePeriodMultiple
	// FlagRestart — SMPCNT_BACK из-за перезапуска MU (smpCnt → 0 не на
	// границе секунды).
	FlagRestart
	// FlagSyncLost / FlagSyncRestored — направление SYNC_CHANGE.
	FlagSyncLost
	FlagSyncRestored
	// FlagPhaseJump — SMPCNT0_PHASE по скачку φ потока, а не по размаху.
	FlagPhaseJump
	// FlagNoASDUChange — NOASDU_MISMATCH из-за смены noASDU в потоке,
	// а не из-за расхождения noASDU заголовка с числом ASDU кадра.
	FlagNoASDUChange
	// FlagAPPIDVLANConflict — SVID_CONFLICT из-за разных APPID/VLAN при
	// одинаковых svID и src MAC, а не из-за разных src MAC [02, 3.2].
	FlagAPPIDVLANConflict
	// FlagCommonCause — TIME_JITTER, большинство задержек окна совпали по
	// времени захвата с задержками многих потоков файла: общая причина —
	// хост захвата или коммутатор, а не MU (jitter_common.go).
	FlagCommonCause
)

// flagNames — имена флагов для JSON, по номеру бита.
var flagNames = [...]string{
	"start_artifact",
	"sample_period_multiple",
	"restart",
	"sync_lost",
	"sync_restored",
	"phase_jump",
	"noasdu_change",
	"appid_vlan_conflict",
	"common_cause",
}

// Has сообщает, выставлены ли все флаги f2.
func (f EventFlags) Has(f2 EventFlags) bool { return f&f2 == f2 }

// Names возвращает имена выставленных флагов по порядку битов.
func (f EventFlags) Names() []string {
	names := make([]string, 0, bits.OnesCount16(uint16(f)))
	for i, n := range flagNames {
		if f&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	return names
}

// MarshalJSON — флаги массивом имён; без флагов — [].
func (f EventFlags) MarshalJSON() ([]byte, error) {
	return json.Marshal(f.Names())
}

// Event — событие анализа. Одинаковые события подряд (поток, источник,
// код, серьёзность, флаги) агрегируются в интервал: Count > 1, Start* —
// первое, End* — последнее (правила — sink.go). Текст — Message
// (event_text.go).
//
// Значения по кодам (их заполняют детекторы, по ним строится Message):
//
//	SV_LENGTH_BAD      Before — поле Length, After — байт после EtherType
//	                   (0 — неизвестно)
//	ASDU_FIELD_SIZE    Before — тег поля (0x82…), After — его размер, байт
//	NOASDU_MISMATCH    Before — noASDU заголовка, After — ASDU в кадре;
//	                   с FlagNoASDUChange — прежний и новый noASDU потока
//	SMPCNT_RANGE       Before — частота (0 — неизвестна), After — smpCnt
//	SMPCNT_GAP, STREAM_LOST, WHOLE_SECOND_SKIP, PUBLISHER_PAUSE, CAPTURE_LOSS
//	                   Before/After — smpCnt до и после разрыва; Dt,
//	                   LostByCnt, LostByTime, Seconds (N), SeqGap;
//	                   PhaseBefore/PhaseAfter — φ участков до и после
//	                   (HasPhase). LostByCnt со знаком: отрицательный —
//	                   счётчик через разрыв ушёл назад (2 → 0 через
//	                   секундную паузу — −3)
//	SMPCNT_BACK        Before/After — smpCnt; FlagRestart — перезапуск MU;
//	                   PhaseBefore/PhaseAfter — φ участков до и после
//	DUPLICATE          Before/After — smpCnt, Dt — интервал до дубля
//	CAPTURE_TIME_BACK  Dt — шаг метки назад (< 0)
//	TIME_JITTER        Dt — интервал с наибольшим отклонением, Before/After —
//	                   наименьший и наибольший интервал окна, Count — кадров;
//	                   FlagCommonCause — общая причина задержек
//	SYNC_CHANGE        Before/After — smpSynch; FlagSyncLost / FlagSyncRestored
//	SMPCNT0_PHASE      Before — φ потока, After — медиана φ группы, Dt —
//	                   расхождение Before − After; без потока (Stream
//	                   пуст) — раскол группы на две подгруппы MU: φ
//	                   отмеченной подгруппы и медиана группы (IsPhaseSplit);
//	                   с FlagPhaseJump — φ до и после скачка, Dt — скачок.
//	                   φ в нс, приведены к (−0,5 с; 0,5 с]; Count —
//	                   интервалов сравнения (окон у скачка — 1)
//	PRP_LAN_MISSING    Before/After — smpCnt первого и последнего отсчёта
//	                   серии; FrameLAN — LAN, где отсчёты есть (в другой
//	                   их нет), FrameFile — её файл
//	PRP_SEQ_GAP        Before/After — SeqNr, SeqGap — пропущено кадров
//	QUALITY            Channel — канал с 1, Before/After — quality канала
//	                   (значимые биты 0–13) до и после
//	DATASET_SIZE_CHANGE Before/After — длина seqData до и после, байт
//	HSR_LSDU_BAD       Before — LSDUsize тега HSR, After — ожидаемое значение
//	CONFREV_CHANGE     Before/After — confRev
//	SMPSYNCH_RESERVED  Before — smpSynch до (−1 — первый ASDU потока),
//	                   After — резервное значение (3, 4, 255)
//	SIMULATION         событие на первом кадре с битом Simulate после
//	                   кадра без него (или первом кадре потока)
//	VLAN_MISSING, APPID_RANGE, DST_MAC_BAD
//	                   одно на поток, кадры — первый и последний кадр
//	                   потока; Before — APPID (APPID_RANGE), dst MAC
//	                   (DST_MAC_BAD, 48 бит, MACValue)
//	VLAN_PRIORITY      событие файла (Stream пуст): Before — число потоков
//	                   по значениям priority 0…7, по байту на значение
//	                   (PriorityCounts), After — ожидаемый priority
//	SVID_CONFLICT      поток — вариант svID, отличный от первого в файле:
//	                   Before/After — src MAC первого варианта и этого
//	                   (48 бит, MACValue); с FlagAPPIDVLANConflict — APPID
//	                   и VLAN ID (APPID<<16 | VID) первого варианта с тем
//	                   же src MAC и этого
//	MU_ASYNC           Before — gmIdentity потока, After — gmIdentity
//	                   большинства потоков при smpSynch = 2 (EUI-64,
//	                   uint64 в int64); кадры — первый и последний кадр
//	                   потока с этим gmIdentity
//	PRP_WRONG_LAN      Before — LanId кадра (0xA, 0xB или другой), After —
//	                   LanId сети файла по имени интерфейса (0 — LanId не
//	                   A/B в файле без роли одной сети)
//	PRP_LSDU_BAD       Before — LSDUsize трейлера, After — ожидаемое
//	                   len − 14 − 4·nVLAN [05, 6.1]
//	PRP_DUP_LEAK       как DUPLICATE: Before/After — smpCnt, Dt — интервал
//	                   до дубля
type Event struct {
	Stream StreamKey
	Source Source
	// FrameFile и FrameLAN — файл и LAN кадра начала события (номер
	// StartFrame — в этом файле). У событий обычных потоков и файлов они
	// совпадают с Source, у объединённого потока A+B — файл и LAN кадра,
	// из которого взят отсчёт.
	FrameFile int
	FrameLAN  LAN
	Code      Code
	Severity  Severity

	StartFrame, EndFrame uint64 // номера кадров в файле источника
	StartTS, EndTS       int64  // нс Unix
	Count                uint32 // число повторов, ≥ 1

	// Before и After — значения до и после (smpCnt, smpSynch, φ в нс…).
	Before, After int64
	// Dt — интервал между кадрами, нс (для разрывов и джиттера).
	Dt int64
	// LostByCnt и LostByTime — оценки потерянных отсчётов по smpCnt
	// и по времени [02, 3.4 SMPCNT_GAP].
	LostByCnt, LostByTime int64
	// Seconds — N для WHOLE_SECOND_SKIP; SeqGap — разрыв PRP SeqNr.
	Seconds int32
	SeqGap  int32
	Flags   EventFlags
	// PhaseBefore и PhaseAfter — φ участков потока до и после разрыва, нс,
	// в (−0,5 с; 0,5 с] [PLAN, уточнения п. 6]; HasPhase — заполнены (у
	// потока φ по обе стороны разрыва).
	PhaseBefore, PhaseAfter int64
	HasPhase                bool
	// Channel — номер канала seqData с 1 у QUALITY; 0 — событие не
	// относится к каналу.
	Channel int32
}

// IsPhaseSplit сообщает, что событие SMPCNT0_PHASE — раскол группы MU на
// две подгруппы (событие файла без потока) [PLAN, уточнения п. 6].
func (e *Event) IsPhaseSplit() bool {
	return e.Code == CodeSmpCnt0Phase && e.Stream == (StreamKey{})
}
