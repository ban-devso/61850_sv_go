package analysis

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Отсчёты потока на интервале для осциллограммы, RMS, векторов и
// сравнения потоков [PLAN, этап 6]. Всё считается по запросу: участок
// файла перечитывается с контрольной точки индекса (как детальный ряд,
// series_detail.go), кадры разбираются заново, значения каналов берутся
// из seqData (decode.ASDU.Value). На горячем пути анализа ничего не
// хранится.
//
// Время отсчёта k из n ASDU потока в кадре — по метке кадра:
//
//	t = t_кадра − (n − 1 − k)/частота
//
// (кадр отправляется после последнего отсчёта). Время «по smpCnt» —
// момент измерения по часам MU: t = S + smpCnt/частота, где S — начало
// секунды. S — ближайшая граница секунды к t − smpCnt/частота − φ₀, φ₀ —
// медиана этой разности по интервалу (фаза φ потока [05, 11.5]). При
// синхронизации MU smpCnt = 0 приходится на 1PPS [05, 4], поэтому время по
// smpCnt сравнимо между синхронными MU и не содержит задержки MU и сети.

// Пределы запросов по отсчётам.
const (
	// WaveMaxSpan — наибольшая длина интервала осциллограммы, RMS и
	// сравнения потоков.
	WaveMaxSpan = 2 * time.Second
	// maxSamples — предел отсчётов одного чтения (защита от потоков
	// с огромной частотой).
	maxSamples = 1 << 20
)

// Ошибки запросов по отсчётам.
var (
	// ErrNoFile — нет файла для перечитывания (загрузка без временной
	// копии, формат без индекса).
	ErrNoFile = errors.New("нет данных файла: участок дампа не перечитать")
	// ErrSpanTooLong — интервал длиннее предела.
	ErrSpanTooLong = errors.New("интервал слишком длинный")
	// ErrBadQuery — неверные параметры запроса.
	ErrBadQuery = errors.New("неверный запрос")
)

// SampleSet — отсчёты (ASDU) потока на интервале по порядку чтения.
// Значения — Channels на отсчёт в Val; у ASDU с меньшим числом каналов
// недостающие — 0 и NCh меньше Channels, лишние каналы отбрасываются.
type SampleSet struct {
	// Stream — поток запроса, Data — поток, из файла которого прочитаны
	// отсчёты (у объединённого потока A+B — поток LAN A или B).
	Stream, Data int
	Rate         int
	NoASDU       int
	Channels     int

	TS      []int64 // время по метке кадра, нс Unix
	FrameTS []int64
	Frame   []uint64 // номер кадра в файле
	Cnt     []uint16
	Sync    []uint8
	NCh     []uint16
	Q       []uint8 // признаки quality отсчёта (SeriesQ*, по всем каналам)
	Val     []int32

	// gap — разрыв по времени между отсчётами, нс (gapNs).
	gap int64
	// phi — φ₀, нс в (−0,5 с; 0,5 с]; phiOK — посчитана.
	phi   int64
	phiOK bool
}

// Len — число отсчётов.
func (s *SampleSet) Len() int { return len(s.TS) }

// Value — значение канала c отсчёта i.
func (s *SampleSet) Value(i, c int) int32 { return s.Val[i*s.Channels+c] }

// periodNs — период отсчётов, нс.
func (s *SampleSet) periodNs() float64 { return 1e9 / float64(s.Rate) }

// cntNs — smpCnt в нс от начала секунды.
func (s *SampleSet) cntNs(i int) int64 {
	return int64(math.Round(float64(s.Cnt[i]) * s.periodNs()))
}

// Phase — φ₀ интервала: медиана (t − smpCnt/частота) mod 1 с, нс
// в (−0,5 с; 0,5 с]; false — нет отсчётов со smpCnt < частоты.
func (s *SampleSet) Phase() (int64, bool) {
	if s.phiOK {
		return s.phi, true
	}
	d := make([]int64, 0, s.Len())
	for i := range s.TS {
		if int(s.Cnt[i]) < s.Rate {
			d = append(d, wrapSecond(s.TS[i]-s.cntNs(i)))
		}
	}
	if len(d) == 0 {
		return 0, false
	}
	slices.Sort(d)
	s.phi, s.phiOK = d[len(d)/2], true
	return s.phi, true
}

// wrapSecond приводит метку к остатку в (−0,5 с; 0,5 с].
func wrapSecond(ts int64) int64 {
	r := ts % 1e9
	if r < 0 {
		r += 1e9
	}
	if r > 5e8 {
		r -= 1e9
	}
	return r
}

// SmpTime — время отсчёта i по smpCnt (момент измерения по часам MU),
// нс Unix; false — smpCnt ≥ частоты.
func (s *SampleSet) SmpTime(i int) (int64, bool) {
	phi, ok := s.Phase()
	if !ok || int(s.Cnt[i]) >= s.Rate {
		return 0, false
	}
	c := s.cntNs(i)
	sec := floorDiv(s.TS[i]-c-phi+5e8, 1e9) * 1e9
	return sec + c, true
}

// Abs — номер отсчёта i от начала эпохи Unix по smpCnt: S·частота + smpCnt
// (ключ выравнивания потоков); false — smpCnt ≥ частоты.
func (s *SampleSet) Abs(i int) (int64, bool) {
	t, ok := s.SmpTime(i)
	if !ok {
		return 0, false
	}
	return floorDiv(t, 1e9)*int64(s.Rate) + int64(s.Cnt[i]), true
}

// gapNs — разрыв по времени между соседними отсчётами: больше
// Config.JitterDelayMaxFrames периодов кадра — предела задержки кадра без
// потерь [PLAN, уточнения п. 7]; так секундные паузы при непрерывном
// smpCnt [05, 11.3] разрывают осциллограмму.
func (s *SampleSet) gapNs() int64 { return s.gap }

// Continuous сообщает, идёт ли отсчёт i сразу за i − 1: шаг smpCnt 1
// (по модулю частоты) и нет разрыва по времени.
func (s *SampleSet) Continuous(i int) bool {
	if i == 0 {
		return false
	}
	step := (int(s.Cnt[i]) - int(s.Cnt[i-1]) + s.Rate) % s.Rate
	return step == 1 && s.TS[i]-s.TS[i-1] <= s.gapNs()
}

// dataStream — поток, из файла которого читаются отсчёты потока i: сам
// поток или, для объединённого A+B, поток LAN A (иначе B) того же ключа.
func (r *Result) dataStream(i int) (int, error) {
	if i < 0 || i >= len(r.Streams) {
		return 0, fmt.Errorf("%w: %d", ErrBadStream, i)
	}
	m := &r.Streams[i]
	if m.Source.File != CombinedFile {
		return i, nil
	}
	best := -1
	for k := range r.Streams {
		o := &r.Streams[k]
		if o.Key == m.Key && o.Source.File != CombinedFile &&
			(best < 0 || o.Source.LAN == LANA && r.Streams[best].Source.LAN != LANA) {
			best = k
		}
	}
	if best < 0 {
		return 0, fmt.Errorf("%w: у объединённого потока %d нет потоков LAN", ErrBadStream, i)
	}
	return best, nil
}

// readSamples читает отсчёты потока stream с временем по метке кадра
// в [from, to].
func (r *Result) readSamples(ctx context.Context, open FileOpener, stream int, from, to int64) (*SampleSet, error) {
	data, err := r.dataStream(stream)
	if err != nil {
		return nil, err
	}
	m := &r.Streams[data]
	if open == nil || !r.HasIndex(m.Source.File) {
		return nil, ErrNoFile
	}
	if m.Rate <= 0 {
		return nil, fmt.Errorf("%w: частота потока %d не определена", ErrBadQuery, stream)
	}
	sc := &sampleScan{
		m: m, from: from, to: to, opt: r.decode,
		// Отсчёты кадра старше его метки не больше чем на noASDU периодов.
		stopAt: to + int64(float64(max(m.NoASDU, 1)+1)*1e9/float64(m.Rate)),
		s:      &SampleSet{Stream: stream, Data: data, Rate: m.Rate, NoASDU: m.NoASDU},
	}
	sc.s.gap = int64(r.cfg.JitterDelayMaxFrames * float64(max(m.NoASDU, 1)) * sc.s.periodNs())
	pos := checkpointAt(r.index[m.Source.File], from)
	f, err := open(m.Source.File, pos)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoFile, err)
	}
	err = capture.Each(ctx, f, sc.frame)
	err = errors.Join(err, f.Close())
	if errors.Is(err, errDetailStop) || errors.Is(err, capture.ErrTruncated) {
		// Обрезанная последняя запись — конец файла.
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("чтение отсчётов: %w", err)
	}
	return sc.s, nil
}

// sampleScan — состояние чтения отсчётов.
type sampleScan struct {
	m                *StreamMetrics
	from, to, stopAt int64
	s                *SampleSet
	df               decode.Frame
	opt              decode.Options // Result.decode
}

// frame обрабатывает кадр файла.
func (sc *sampleScan) frame(cf *capture.Frame) error {
	if cf.TS > sc.stopAt {
		return errDetailStop
	}
	if cf.TS < sc.from {
		return nil
	}
	df := &sc.df
	if df.DecodeWith(cf.Data, sc.opt) != nil || !streamMatch(sc.m, df) {
		return nil
	}
	n := 0
	for i := range df.ASDUs {
		if a := &df.ASDUs[i]; a.Valid && string(a.SvID) == sc.m.Key.SvID {
			n++
		}
	}
	s := sc.s
	per := s.periodNs()
	k := 0
	for i := range df.ASDUs {
		a := &df.ASDUs[i]
		if !a.Valid || string(a.SvID) != sc.m.Key.SvID {
			continue
		}
		ts := cf.TS - int64(math.Round(float64(n-1-k)*per))
		k++
		if ts < sc.from || ts > sc.to {
			continue
		}
		if s.Len() >= maxSamples {
			return fmt.Errorf("%w: больше %d отсчётов", ErrSpanTooLong, maxSamples)
		}
		sc.add(cf, a, ts)
	}
	return nil
}

// add добавляет отсчёт ASDU a.
func (sc *sampleScan) add(cf *capture.Frame, a *decode.ASDU, ts int64) {
	s := sc.s
	nch := a.Channels()
	if s.Channels == 0 {
		s.Channels = nch
	}
	var qm uint16
	for c := range nch {
		if q := a.Quality(c).Bits(); q != 0 {
			qm |= qualityAttrs(q)
		}
	}
	s.TS = append(s.TS, ts)
	s.FrameTS = append(s.FrameTS, cf.TS)
	s.Frame = append(s.Frame, cf.Num)
	s.Cnt = append(s.Cnt, a.SmpCnt)
	s.Sync = append(s.Sync, a.SmpSynch)
	s.NCh = append(s.NCh, uint16(min(nch, s.Channels))) //nolint:gosec // каналов < 2^16
	s.Q = append(s.Q, seriesQuality(qm))
	for c := range s.Channels {
		var v int32
		if c < nch {
			v = a.Value(c)
		}
		s.Val = append(s.Val, v)
	}
}

// streamMatch сообщает, относится ли кадр к потоку m (кроме svID ASDU).
func streamMatch(m *StreamMetrics, df *decode.Frame) bool {
	k := &m.Key
	return df.Src == k.Src && df.Dst == k.Dst && df.APPID == k.APPID &&
		vidOf(df) == k.VID && lanOf(df) == m.Source.LAN
}
