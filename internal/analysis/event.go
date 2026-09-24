package analysis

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
)

// Event — событие анализа. Одинаковые события подряд (поток, источник,
// код) агрегируются в интервал: Count > 1, Start* — первое, End* — последнее.
type Event struct {
	Stream   StreamKey
	Source   Source
	Code     Code
	Severity Severity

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
}

// Message возвращает описание события на русском. Аллоцирует; вызывается
// при выводе, а не на горячем пути.
func (e *Event) Message() string {
	return e.Code.String()
}
