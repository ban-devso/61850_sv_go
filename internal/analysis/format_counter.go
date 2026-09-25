package analysis

import (
	"time"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Группа «счётчик/формат» [02, 3.4]: SV_LENGTH_BAD, ASDU_FIELD_SIZE,
// NOASDU_MISMATCH (из decode и смена noASDU в потоке), SMPCNT_RANGE,
// SMPCNT_BACK (с перезапуском MU), DUPLICATE. Файл принадлежит группе;
// ядро только вызывает хуки ниже (порядок — Engine).
//
// Шаг smpCnt между соседними ASDU потока (внутри кадра и между кадрами)
// берётся по модулю частоты: step = (cur − prev) mod частота.
//
//   - step = 1 — норма (в том числе перенос частота−1 → 0);
//   - step = 0 — DUPLICATE (кроме объединённого потока A+B: там дубли по
//     дизайну удаляет группа PRP), в файле выхода LRE — PRP_DUP_LEAK
//     (dupCode, prp_p1.go);
//   - 2·step ≥ частота — SMPCNT_BACK: шаг назад не меньше половины модуля
//     [02, 3.4], [05, 12.3]. Перезапуск MU (FlagRestart) — если после шага
//     назад smpCnt ≤ частота·Config.SmpCntRestartMax, то есть счёт начат
//     заново с 0 или малого значения. Условие «не на границе секунды»
//     выполняется само: спад с частота−1 (граница секунды) до малого
//     значения — шаг вперёд, а не назад;
//   - иначе — разрыв вперёд: событие выдаёт группа «время», здесь он
//     только учитывается в метриках порядка.
//
// Переход между кадрами с разрывом по времени (dt > k·Δt_frame, k — порог
// STREAM_LOST) по счётчику не классифицируется: через паузу сравнение по
// модулю не имеет смысла (на реальных дампах через секундную паузу smpCnt
// идёт 2 → 0 [05, 11.3]), такой разрыв — событие группы «время». ASDU со
// smpCnt ≥ частоты (SMPCNT_RANGE) в сравнении шагов не участвуют.

// counterEngine — состояние группы на уровне движка.
type counterEngine struct{} //nolint:unused // заготовка группы

// counterFile — состояние группы на уровне файла.
type counterFile struct{} //nolint:unused // заготовка группы

// counterStream — состояние группы на уровне потока.
type counterStream struct {
	// timeGap — переход текущего кадра — разрыв по времени; rangeDone —
	// SMPCNT_RANGE текущего кадра уже выдан (одно событие на кадр); back —
	// на текущем кадре был SMPCNT_BACK (граница участка φ, phase.go).
	timeGap   bool
	rangeDone bool
	back      bool

	m   CounterMetrics
	has bool // был хотя бы один ASDU
}

// FormatCounts — число проблем формата decode по кодам.
type FormatCounts struct {
	LengthBad      uint64 `json:"length_bad"`      // SV_LENGTH_BAD
	FieldSize      uint64 `json:"field_size"`      // ASDU_FIELD_SIZE
	NoASDUMismatch uint64 `json:"noasdu_mismatch"` // NOASDU_MISMATCH: noASDU ≠ числу ASDU в кадре
}

// CounterMetrics — метрики группы в StreamMetrics.Counter [02, 3.5 P0/P1].
type CounterMetrics struct {
	// MinSmpCnt и MaxSmpCnt — по всем валидным ASDU потока.
	MinSmpCnt int `json:"min_smpcnt"`
	MaxSmpCnt int `json:"max_smpcnt"`
	// OrderOK — порядок smpCnt корректен: нет шагов назад, дублей
	// и разрывов по счётчику (разрывы по времени с шагом 1 не нарушают
	// порядок).
	OrderOK bool `json:"order_ok"`
	// Gaps — разрывы вперёд по счётчику (шаг > 1, меньше половины модуля,
	// или любой шаг ≠ 1 через разрыв по времени); Backs — SMPCNT_BACK,
	// из них Restarts — перезапуски MU; Duplicates — повторы smpCnt;
	// OutOfRange — ASDU со smpCnt ≥ частоты.
	Gaps       uint64 `json:"gaps"`
	Backs      uint64 `json:"backs"`
	Restarts   uint64 `json:"restarts"`
	Duplicates uint64 `json:"duplicates"`
	OutOfRange uint64 `json:"out_of_range"`

	// NoASDUMin и NoASDUMax — ASDU потока в кадре; NoASDUChanges — смены
	// noASDU между соседними кадрами.
	NoASDUMin     int    `json:"noasdu_min"`
	NoASDUMax     int    `json:"noasdu_max"`
	NoASDUChanges uint64 `json:"noasdu_changes"`

	// Tags — объединение тегов ASDU (String: «80 82 83 85 87»);
	// TagsVaried — набор тегов менялся.
	Tags       decode.TagSet `json:"tags"`
	TagsVaried bool          `json:"tags_varied"`
	// ChannelsMin и ChannelsMax — каналов в seqData.
	ChannelsMin int `json:"channels_min"`
	ChannelsMax int `json:"channels_max"`
	// Наличие полей хотя бы в одном ASDU.
	HasSmpRate    bool `json:"has_smprate"`
	HasRefrTm     bool `json:"has_refrtm"`
	HasGmIdentity bool `json:"has_gmidentity"`

	// Format — проблемы формата кадров, отнесённых к потоку по svID.
	Format FormatCounts `json:"format"`
	// ConfRevFirst и ConfRevLast — confRev первого и последнего ASDU.
	ConfRevFirst uint32 `json:"confrev_first"`
	ConfRevLast  uint32 `json:"confrev_last"`
}

// Теги полей ASDU [05, 1.2].
const (
	counterTagRefrTm     = 0x84
	counterTagGmIdentity = 0x89
)

// onFormatProblem вызывается для кадра SV с df.Problems ≠ 0 до разбиения
// на потоки (шаг 2 Feed). Событие на кадр по каждому коду. Поток — по
// svID первого ASDU (для ASDU_FIELD_SIZE — первого испорченного); без
// svID (SV_LENGTH_BAD до разбора ASDU) событие уровня файла, ключ потока
// заполнен без svID. Значения: SV_LENGTH_BAD — Length и число байт после
// EtherType; ASDU_FIELD_SIZE — тег и длина поля; NOASDU_MISMATCH — noASDU
// заголовка и число ASDU.
func (e *Engine) onFormatProblem(fs *fileState, cf *capture.Frame, df *decode.Frame) {
	type problem struct {
		p             decode.Problem
		code          Code
		before, after int64
	}
	var bad *decode.ASDU
	for i := range df.ASDUs {
		if df.ASDUs[i].BadTag != 0 {
			bad = &df.ASDUs[i]
			break
		}
	}
	probs := [...]problem{
		{decode.SVLengthBad, CodeSVLengthBad, int64(df.Length), int64(df.PayloadLen)},
		{decode.ASDUFieldSize, CodeASDUFieldSize, 0, 0},
		{decode.NoASDUMismatch, CodeNoASDUMismatch, int64(df.NoASDU), int64(len(df.ASDUs))},
	}
	if bad != nil {
		probs[1].before, probs[1].after = int64(bad.BadTag), int64(bad.BadLen)
	}
	for k := range probs {
		pr := &probs[k]
		if !df.Problems.Has(pr.p) {
			continue
		}
		var svid []byte
		if pr.p == decode.ASDUFieldSize && bad != nil {
			svid = bad.SvID
		}
		if len(svid) == 0 {
			svid = counterSvID(df)
		}
		ev := fs.event(pr.code, cf)
		ev.Before, ev.After = pr.before, pr.after
		if len(svid) > 0 {
			s := e.streamOf(fs, Source{File: fs.idx, LAN: lanOf(df)}, df, svid)
			s.counter.m.Format.add(pr.p)
			ev.Stream, ev.Source = s.key, s.src
		} else {
			ev.Source.LAN = lanOf(df)
			ev.Stream = StreamKey{Src: df.Src, Dst: df.Dst, APPID: df.APPID, VID: vidOf(df)}
		}
		e.emit(&ev)
	}
}

// counterSvID возвращает svID первого ASDU кадра, где он есть.
func counterSvID(df *decode.Frame) []byte {
	for i := range df.ASDUs {
		if len(df.ASDUs[i].SvID) > 0 {
			return df.ASDUs[i].SvID
		}
	}
	return nil
}

// add учитывает проблему формата.
func (f *FormatCounts) add(p decode.Problem) {
	switch p {
	case decode.SVLengthBad:
		f.LengthBad++
	case decode.ASDUFieldSize:
		f.FieldSize++
	case decode.NoASDUMismatch:
		f.NoASDUMismatch++
	default:
	}
}

// onFrame вызывается на каждый кадр потока после вывода частоты, перед
// onASDU: смена noASDU (NOASDU_MISMATCH, значения — noASDU prev и cur)
// и признак разрыва по времени для onASDU.
func (c *counterStream) onFrame(e *Engine, s *stream, tr *frameTransition) {
	c.rangeDone = false
	c.timeGap = false
	c.back = false
	n := int(tr.Cur.NoASDU)
	if !c.has {
		c.m.NoASDUMin, c.m.NoASDUMax = n, n
	}
	c.m.NoASDUMin, c.m.NoASDUMax = min(c.m.NoASDUMin, n), max(c.m.NoASDUMax, n)
	if tr.Prev == nil {
		return
	}
	// Граница паузы по времени — общая с классификатором разрывов (gap.go):
	// такой переход целиком классифицирует группа «время».
	c.timeGap = isTimeGap(&e.cfg, s.rate, tr)
	if tr.Cur.NoASDU != tr.Prev.NoASDU {
		c.m.NoASDUChanges++
		ev := tr.event(s, CodeNoASDUMismatch)
		ev.Before, ev.After = int64(tr.Prev.NoASDU), int64(n)
		ev.Flags |= FlagNoASDUChange
		e.emit(&ev)
	}
}

// onASDU вызывается на каждый валидный ASDU потока в порядке потока:
// prev — предыдущий ASDU (внутри кадра или последний ASDU прошлого кадра),
// nil у первого ASDU потока. Частота — s.rate.
func (c *counterStream) onASDU(e *Engine, s *stream, fr *frameObs, prev, cur *asduObs) {
	c.account(cur)
	cnt := int(cur.SmpCnt)
	if cnt >= s.rate {
		c.m.OutOfRange++
		if !c.rangeDone {
			c.rangeDone = true
			ev := s.event(CodeSmpCntRange, nil, fr)
			ev.Before, ev.After = int64(s.rate), int64(cnt)
			e.emit(&ev)
		}
		return
	}
	if prev == nil || int(prev.SmpCnt) >= s.rate {
		return
	}
	// Переход между кадрами: prev — последний ASDU предыдущего кадра.
	between := prev == s.tr.PrevASDU
	step := modStep(cnt, int(prev.SmpCnt), s.rate)
	switch {
	case step == 1:
		return
	case between && c.timeGap:
		c.m.Gaps++
		return
	case step == 0:
		c.m.Duplicates++
		if s.src.LAN == LANAB {
			return
		}
		c.emitStep(e, s, fr, between, dupCode(s), prev, cur, 0)
	case 2*step >= s.rate:
		c.m.Backs++
		c.back = true
		var fl EventFlags
		if int64(cnt) <= int64(s.rate)*e.cfg.SmpCntRestartMax.Nanoseconds()/int64(time.Second) {
			c.m.Restarts++
			fl = FlagRestart
		}
		c.emitStep(e, s, fr, between, CodeSmpCntBack, prev, cur, fl)
	default:
		c.m.Gaps++
	}
}

// emitStep выдаёт событие шага smpCnt prev → cur: между кадрами — от
// предыдущего кадра к fr с dt, внутри кадра — на кадре fr.
func (c *counterStream) emitStep(e *Engine, s *stream, fr *frameObs, between bool,
	code Code, prev, cur *asduObs, fl EventFlags,
) {
	var ev Event
	if between {
		ev = s.tr.event(s, code)
	} else {
		ev = s.event(code, nil, fr)
	}
	ev.Before, ev.After = int64(prev.SmpCnt), int64(cur.SmpCnt)
	ev.Flags |= fl
	e.emit(&ev)
}

// account учитывает ASDU в метриках.
func (c *counterStream) account(a *asduObs) {
	m := &c.m
	cnt, ch := int(a.SmpCnt), int(a.Channels)
	if !c.has {
		c.has = true
		m.MinSmpCnt, m.MaxSmpCnt = cnt, cnt
		m.ChannelsMin, m.ChannelsMax = ch, ch
		m.Tags = a.Tags
		m.ConfRevFirst = a.ConfRev
	}
	m.MinSmpCnt, m.MaxSmpCnt = min(m.MinSmpCnt, cnt), max(m.MaxSmpCnt, cnt)
	m.ChannelsMin, m.ChannelsMax = min(m.ChannelsMin, ch), max(m.ChannelsMax, ch)
	if a.Tags != m.Tags {
		m.TagsVaried = true
		m.Tags |= a.Tags
	}
	m.ConfRevLast = a.ConfRev
}

// counterFinish вызывается в Finish после завершения прогрева всех потоков.
func (e *Engine) counterFinish() {}

// fill заполняет метрики группы.
func (c *counterStream) fill(m *CounterMetrics) {
	*m = c.m
	m.OrderOK = m.Gaps == 0 && m.Backs == 0 && m.Duplicates == 0
	m.HasSmpRate = m.Tags.Has(0x86)
	m.HasRefrTm = m.Tags.Has(counterTagRefrTm)
	m.HasGmIdentity = m.Tags.Has(counterTagGmIdentity)
}
