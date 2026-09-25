package analysis

import (
	"encoding/binary"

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

// String — имя LAN: "none" (без RCT), "A", "B", "other", "A+B".
func (l LAN) String() string {
	switch l {
	case LANNone:
		return "none"
	case LANA:
		return "A"
	case LANB:
		return "B"
	case LANAB:
		return "A+B"
	default:
		return "other"
	}
}

// MarshalText — LAN строкой, как String (JSON).
func (l LAN) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// CombinedFile — Source.File объединённого потока A/B.
const CombinedFile = -1

// Source — источник наблюдения (файл, LanId) [PLAN 2.1]. Поток ведётся
// раздельно по каждому источнику и, при наличии пары A/B, в объединённом
// виде (File = CombinedFile, LAN = LANAB).
type Source struct {
	File int // индекс файла, как capture.Frame.Source
	LAN  LAN
}

// FileInfo — сведения о входном файле. Name задаёт вызывающий, остальное
// заполняет Finish.
type FileInfo struct {
	Name string // имя файла (по нему определяется интерфейс eth0/eth1/prp0)

	Frames   uint64 // кадров Ethernet
	SVFrames uint64 // из них SV (df != nil)
	// FirstTS и LastTS — метки первого и последнего кадра файла, нс Unix.
	FirstTS, LastTS int64
	// Backwards — кадров с меткой меньше, чем у предыдущего кадра файла.
	Backwards uint64

	Timing  TimingFileMetrics  // группа «время» (timing.go)
	Capture CaptureFileMetrics // группа «межпотоковые» (cross.go)
	// Role — роль файла по имени интерфейса: LAN A, LAN B, выход LRE
	// (Config.IfaceLANA…, iface.go) [PLAN, уточнения п. 17, 19].
	Role IfaceRole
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

// RateFlags — уточнения вывода частоты (warmup.go).
type RateFlags uint8

// Флаги вывода частоты.
const (
	// RateNoWrap — прогрев закончился без переноса smpCnt через 0 (дамп
	// короче секунды или лимит буфера); частота — по медиане dt.
	RateNoWrap RateFlags = 1 << iota
	// RateSnapped — частота взята из стандартной таблицы по оценке медианы
	// dt, а не как max smpCnt + 1 (интерпретация [02, 3.3] шаг 3).
	RateSnapped
	// RateSmpRateUnused — поле smpRate есть, но не дало частоту: smpMod = 0
	// (отсчётов на номинальный период, номинал сети неизвестен), smpMod = 2
	// с smpRate ≠ 1, другое smpMod или smpRate = 0.
	RateSmpRateUnused
	// RateConfirmed — частота, привязанная к таблице по медиане dt
	// (RateSnapped), подтверждена переносом smpCnt частота−1 → 0 после
	// прогрева: шаг 2 [02, 3.3] выполнен по потоку, RateBy = RateWrap.
	// Буфер прогрева короче секунды паузы, поэтому секундная пауза на
	// переносе в начале потока иначе оставила бы RateInterval.
	RateConfirmed
)

// StreamMetrics — метрики потока по одному источнику [02, 3.5 P0].
// Базовые поля заполняет ядро (metrics.go), вложенные структуры — группы
// детекторов в своих файлах.
type StreamMetrics struct {
	Key    StreamKey
	Source Source
	Frames uint64
	ASDUs  uint64
	Rate   int
	RateBy RateSource
	NoASDU int

	// RateEstimate — оценка частоты noASDU / медиана dt по буферу прогрева,
	// отсч./с; 0 — не оценивалась (меньше двух кадров) [02, 3.3].
	RateEstimate float64
	// RateMismatch — оценки по smpCnt (max + 1) и по медиане dt расходятся
	// больше Config.RateMismatch [02, 3.3]. Кода события для этого в
	// [02, 3.4] нет, поэтому это флаг метрик.
	RateMismatch bool
	RateFlags    RateFlags
	// MaxSmpCnt — максимальный smpCnt в буфере прогрева.
	MaxSmpCnt int
	// FirstTS и LastTS — метки первого и последнего кадра потока, нс Unix.
	FirstTS, LastTS int64
	// StartDelay — через сколько после первого кадра файла начался поток,
	// EndEarly — за сколько до последнего кадра файла он закончился, нс
	// (≥ 0) [PLAN, уточнения п. 12]. У объединённого потока A+B — от
	// наиболее раннего начала и позднего конца файлов его потоков LAN.
	// Событий края потока не дают: MU, начавший писать через 0,8–0,9 с
	// после старта файла, — пауза, начало которой не попало в файл.
	StartDelay int64 `json:"start_delay_ns"`
	EndEarly   int64 `json:"end_early_ns"`
	// VLANPriority — priority первого тега 802.1Q первого кадра потока,
	// −1 — без тега [02, 3.5].
	VLANPriority int
	// SmpCnt0 — все моменты smpCnt = 0 (метки кадров с таким ASDU)
	// [02, 3.5 P0].
	SmpCnt0 SmpCntZeros

	Counter CounterMetrics // format_counter.go
	Timing  TimingMetrics  // gap.go, timing.go
	Sync    SyncMetrics    // sync.go
	PRP     PRPMetrics     // prp.go
	Phase   PhaseMetrics   // phase.go
	Capture CaptureMetrics // cross.go
	Dataset DatasetMetrics // dataset.go
	// Identity — группа «конфигурация и идентификация» (identity.go).
	Identity IdentityMetrics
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

	// series — пирамиды рядов по индексу Streams (Options.Series), index —
	// контрольные точки по индексу Files (Options.SeekIndex); см. series.go.
	series []*Series
	index  [][]Checkpoint
	// decode — настройки разбора кадров анализа (Config.DecodeOptions) для
	// перечитывания файла.
	decode decode.Options
	// cfg — пороги анализа для запросов по отсчётам (samples.go).
	cfg Config
}

// Options — необязательные возможности движка для web-интерфейса; это не
// пороги анализа, поэтому не часть Config и файла --config. По умолчанию
// выключены: CLI analyze за них не платит.
type Options struct {
	// Series — строить пирамиду рядов потоков для графиков (series.go).
	Series bool
	// SeekIndex — вести по файлам индекс «время → смещение» для
	// перечитывания участка файла (детальный ряд, series_detail.go).
	SeekIndex bool
}

// Engine ведёт потоковый анализ: кадры подаются по одному в порядке
// времени (после capture.Merger), результат — Finish.
//
// Порядок обработки кадра в Feed (фиксирован, группы детекторов на него
// опираются):
//
//  1. Файл: счётчики, метки, e.onFileFrame (timing.go: CAPTURE_TIME_BACK).
//     Кадр не SV (df == nil) дальше не идёт, кроме шага 4 (кадр с RCT
//     PRP-1 от src MAC, уже встречавшегося в SV источника, — feedRCT)
//     и шага 7.
//  2. Формат: e.onFormatProblem при df.Problems ≠ 0 (format_counter.go).
//  3. ASDU кадра делятся на серии по svID (невалидные пропускаются), для
//     каждой серии находится поток (StreamKey × Source) и строится
//     наблюдение кадра frameObs с валидными ASDU. Сразу, в том числе
//     в прогреве, — e.datasetOnSeries для ASDU серии и один раз на кадр
//     с тегом HSR — e.datasetOnHSR (dataset.go: quality, размер seqData,
//     HSR работают на кадре decode, а не в dispatch).
//  4. PRP по src MAC: при первой серии кадра с RCT — e.prpOnMACFrame
//     (prp.go), затем обновление счётчика кадров MAC для seqGap. Кадры
//     не SV с RCT (supervision 0x88FB, GOOSE…) расходуют тот же SeqNr
//     источника [05, 6.1] и проходят этот шаг без потока.
//  5. Поток: в прогреве наблюдение копируется в буфер; по окончании
//     прогрева выводится частота и буфер прогоняется через dispatch
//     в исходном порядке. После прогрева dispatch вызывается сразу.
//     dispatch (stream.go) вызывает детекторы в порядке:
//     counter.onFrame → counter.onASDU для каждого ASDU (переходы
//     prev→cur внутри кадра и между кадрами) → gap.onTransition →
//     timing.onTransition → sync.onFrame → prp.onFrame → phase.onFrame →
//     ident.onFrame.
//  6. Объединённый поток: для серий LAN A/B — e.prpCombine (prp.go);
//     группа PRP сама отдаёт отобранные кадры в e.feedStream объединённого
//     потока, который проходит тот же шаг 5.
//  7. Межпотоковые: e.crossOnFileFrame (cross.go) с водяным знаком файла,
//     затем e.jitterOnFileFrame (jitter_common.go) — общая причина
//     TIME_JITTER по тому же водяному знаку.
//
// Finish: prpFinish → завершение прогрева всех потоков → prpHoldFinish →
// counterFinish → timingFinish → syncFinish → identFinish → phaseFinish →
// crossFinish → phaseAttrs → sinkFinish → сборка метрик.
type Engine struct {
	cfg   Config
	opts  Options
	files []*fileState
	// comb — псевдофайл объединённых потоков (Source.File = CombinedFile).
	comb fileState

	// Интернирование svID: индекс по строке и строки по индексу.
	svidIdx   map[string]uint32
	svidNames []string
	streams   map[streamID]*stream
	order     []*stream // в порядке создания: детерминированный вывод
	keys      map[keyID]*keyState
	macs      map[macID]*macState

	// Переиспользуемые буферы кадра: наблюдение и его ASDU.
	obs   frameObs
	asdus []asduObs
	// pool — буферы прогрева завершивших прогрев потоков.
	pool []warmBuf
	// dts — буфер интервалов для медианы dt при выводе частоты.
	dts []int64

	// Состояния групп детекторов на уровне движка.
	counter counterEngine //nolint:unused // заготовка группы, format_counter.go
	timing  timingEngine  //nolint:unused // заготовка группы, timing.go
	sync    syncEngine    //nolint:unused // заготовка группы, sync.go
	prp     prpEngine     //nolint:unused // заготовка группы, prp.go
	cross   crossEngine   //nolint:unused // заготовка группы, cross.go
	sink    sink          // sink.go

	// spy — наблюдатель dispatch для тестов (nil в работе): получает
	// переход каждого кадра после детекторов.
	spy func(s *stream, tr *frameTransition)

	result *Result
}

// NewEngine создаёт анализ для набора файлов одного захвата.
func NewEngine(cfg Config, files []FileInfo) *Engine {
	return NewEngineWith(cfg, Options{}, files)
}

// NewEngineWith создаёт анализ с дополнительными возможностями opts.
func NewEngineWith(cfg Config, opts Options, files []FileInfo) *Engine {
	e := &Engine{
		cfg:     cfg,
		opts:    opts,
		svidIdx: make(map[string]uint32),
		streams: make(map[streamID]*stream),
		keys:    make(map[keyID]*keyState),
		macs:    make(map[macID]*macState),
	}
	e.comb = fileState{idx: CombinedFile}
	for i := range files {
		e.addFile(files[i])
	}
	e.sink.init(&e.cfg)
	return e
}

// addFile добавляет состояние файла с индексом len(e.files).
func (e *Engine) addFile(fi FileInfo) {
	e.files = append(e.files, &fileState{idx: len(e.files), info: fi, role: e.cfg.IfaceRoleOf(fi.Name)})
}

// file возвращает состояние файла i; неизвестные индексы добавляются.
func (e *Engine) file(i int) *fileState {
	for i >= len(e.files) {
		e.addFile(FileInfo{})
	}
	return e.files[i]
}

// Feed обрабатывает кадр. df == nil — кадр не SV (учитываются время для
// CAPTURE_TIME_BACK, счётчики файла и RCT PRP-1 в счётчике SeqNr src MAC).
// Данные cf и df после возврата не используются.
func (e *Engine) Feed(cf *capture.Frame, df *decode.Frame) {
	fs := e.file(max(cf.Source, 0))
	back := fs.account(cf.TS)
	if e.opts.SeekIndex {
		fs.seek.add(cf.TS, cf.Offset, cf.Num)
	}
	e.onFileFrame(fs, cf, back)
	if df != nil {
		fs.svFrames++
		if df.Problems != 0 {
			e.onFormatProblem(fs, cf, df)
		}
		e.feedSV(fs, cf, df, back)
	} else {
		e.feedRCT(fs, cf)
	}
	e.crossOnFileFrame(fs, cf)
	e.jitterOnFileFrame(fs)
}

// Трейлер PRP-1 (RCT) [05, 6.1]: SeqNr, LanId и LSDUsize, суффикс 0x88FB.
const (
	rctLen = 6
	fcsLen = 4
)

// rctOf ищет RCT PRP-1 с LanId A или B в последних 6 байтах кадра, затем
// без 4 байт FCS (как decode) и возвращает SeqNr и LAN.
func rctOf(data []byte) (seq uint16, lan LAN, ok bool) {
	for _, end := range [2]int{len(data), len(data) - fcsLen} {
		if end-rctLen < macHeaderLen || binary.BigEndian.Uint16(data[end-2:]) != decode.PRPSuffix {
			continue
		}
		switch data[end-4] >> 4 {
		case 0xA:
			lan = LANA
		case 0xB:
			lan = LANB
		default:
			return 0, LANNone, false
		}
		return binary.BigEndian.Uint16(data[end-rctLen:]), lan, true
	}
	return 0, LANNone, false
}

// macHeaderLen — dst MAC, src MAC и EtherType.
const macHeaderLen = 14

// feedRCT учитывает кадр не SV с RCT PRP-1 (supervision 0x88FB, GOOSE
// и т.п.) в счётчике (Source, src MAC), как кадр SV без валидных ASDU:
// он расходует SeqNr источника, и без него каждый такой кадр давал бы
// ложный PRP_SEQ_GAP и +1 к SeqGap паузы. Учитываются только src MAC,
// уже встречавшиеся в SV этого источника: счётчики MAC без SV не нужны.
func (e *Engine) feedRCT(fs *fileState, cf *capture.Frame) {
	seq, lan, ok := rctOf(cf.Data)
	if !ok {
		return
	}
	id := macID{file: int32(fs.idx), lan: lan} //nolint:gosec // индекс файла мал
	copy(id.src[:], cf.Data[6:12])
	ms, ok := e.macs[id]
	if !ok {
		return
	}
	e.obs = frameObs{
		Num:    cf.Num,
		TS:     cf.TS,
		File:   id.file,
		LAN:    lan,
		HasRCT: true,
		Seq:    seq,
		LSDUOK: true,
	}
	e.macFrame(ms, nil, &e.obs)
}

// feedSV делит ASDU кадра на серии по svID и отдаёт их потокам.
func (e *Engine) feedSV(fs *fileState, cf *capture.Frame, df *decode.Frame, back bool) {
	src := Source{File: fs.idx, LAN: lanOf(df)}
	macDone, hsrDone := false, false
	for i := 0; i < len(df.ASDUs); {
		first := &df.ASDUs[i]
		if !first.Valid {
			i++
			continue
		}
		s := e.streamOf(fs, src, df, first.SvID)
		j := i
		fr := e.buildObs(cf, df, first.SvID, &i, back)
		e.datasetOnSeries(s, fr, df.ASDUs[j:i])
		if df.HSR.Present && !hsrDone {
			e.datasetOnHSR(fs, s, cf, fr, &df.HSR)
			hsrDone = true
		}
		if df.PRP.Present && !macDone {
			e.macFrame(s.mac, s, fr)
			macDone = true
		}
		if s.mac != nil {
			fr.MacN = s.mac.n
		}
		e.feedStream(s, fr, e.asdus)
		if src.LAN == LANA || src.LAN == LANB {
			e.prpCombine(s.ks, s, fr, e.asdus)
		}
	}
	if df.HSR.Present && !hsrDone {
		e.datasetOnHSR(fs, nil, cf, nil, &df.HSR)
	}
	if df.PRP.Present && !macDone {
		// Кадр без валидных ASDU тоже расходует SeqNr источника.
		e.obs = frameObs{
			Num:  cf.Num,
			TS:   cf.TS,
			File: int32(fs.idx), //nolint:gosec // индекс файла мал
			LAN:  src.LAN,
		}
		e.obs.setRCT(&df.PRP)
		e.macFrame(e.macOf(src, df.Src), nil, &e.obs)
	}
}

// Finish завершает анализ: сбрасывает буферы прогрева и задержанные
// разрывы, считает межпотоковые метрики и возвращает результат.
// Повторный вызов возвращает тот же результат.
func (e *Engine) Finish() *Result {
	if e.result != nil {
		return e.result
	}
	e.prpFinish()
	for _, s := range e.order {
		if s.warming {
			e.endWarmup(s)
		}
	}
	e.prpHoldFinish()
	e.counterFinish()
	e.timingFinish()
	e.syncFinish()
	e.identFinish()
	e.phaseFinish()
	e.crossFinish()
	e.phaseAttrs()
	e.sinkFinish()

	res := &Result{
		Files:   e.fileMetrics(),
		Streams: e.streamMetrics(),
		decode:  e.cfg.DecodeOptions(),
		cfg:     e.cfg,
	}
	e.sink.fill(res)
	e.seriesFinish(res)
	e.result = res
	return res
}
