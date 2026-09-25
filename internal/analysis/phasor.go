package analysis

import (
	"context"
	"fmt"
	"math"
)

// Векторы (фазоры) основной гармоники по ДПФ [PLAN, этап 6].
//
// Окно — N периодов номинальной частоты сети, начиная с момента At.
// В окно попадают отсчёты с временем t ∈ [At, At + N/f); время — по
// smpCnt (BasisSmpCnt, по умолчанию) или по метке кадра (BasisFrame),
// см. samples.go. Комплексная амплитуда канала:
//
//	X = (2/M) · Σ x(tᵢ) · e^(−j·2π·f·(tᵢ − At)),
//
// M — отсчётов в окне. Для x = √2·X_rms·cos(2π·f·t + θ) |X|/√2 = X_rms,
// arg X = θ + 2π·f·(At − t₀) — угол в общей для всех потоков шкале At,
// поэтому углы разных MU сравнимы, если время отсчётов сравнимо.
//
// Время по smpCnt — момент измерения по часам MU: при синхронизации
// smpCnt = 0 совпадает с 1PPS [05, 4], и углы разных MU сравниваются без
// задержек MU и сети. Сдвиг smpCnt на 2 отсчёта при 4000 Гц — 500 мкс,
// то есть 360°·50·0,0005 = 9° на 50 Гц. Время по метке кадра включает
// задержку MU и сети (φ потока) и подходит для несинхронных MU.

// PhasorBasis — шкала времени отсчётов для ДПФ.
type PhasorBasis uint8

// Шкалы времени.
const (
	BasisSmpCnt PhasorBasis = iota // по smpCnt от начала секунды
	BasisFrame                     // по метке кадра
)

// String — "smpcnt" или "frame".
func (b PhasorBasis) String() string {
	if b == BasisFrame {
		return "frame"
	}
	return "smpcnt"
}

// PhasorMaxPeriods — наибольшее окно ДПФ, периодов сети (1 с при 50 Гц).
const PhasorMaxPeriods = 50

// ChannelRef — канал потока: индекс потока в Result.Streams и канала.
type ChannelRef struct {
	Stream, Channel int
}

// PhasorQuery — запрос векторов.
type PhasorQuery struct {
	Streams []int
	At      int64 // начало окна, нс Unix
	Periods int   // периодов в окне; 0 — 1
	Grid    int   // 0 — Config.GridFrequency
	Basis   PhasorBasis
	// Ref — опорный канал углов; Channel < 0 — Ua (4) при 8 каналах,
	// иначе 0; Stream < 0 — первый поток запроса.
	Ref  ChannelRef
	Raw  bool
	Open FileOpener
}

// PhasorStream — векторы каналов одного потока.
type PhasorStream struct {
	Stream, Data int
	SvID         string
	// Synced — у всех отсчётов окна smpSynch ≠ 0.
	Synced bool
	// PhaseUs — φ потока около окна (samples.go), мкс; разность углов по
	// шкалам smpCnt и меток кадров — 360°·f·Δφ. NaN — не посчитана.
	PhaseUs  float64
	Scaled   bool
	Channels []Channel
	// Samples и Expected — отсчётов в окне и ожидается (N·частота/f).
	Samples, Expected int
	// Mag — действующее значение основной гармоники, Angle — угол, °,
	// относительно опорного канала в (−180; 180]; RawAngle — угол
	// относительно At без опорного канала. NaN — нет значения.
	Mag, Angle, RawAngle []float64
	// Error — почему векторов нет (разрыв в окне и т. п.); "" — есть.
	Error string
}

// Phasors — ответ на запрос векторов.
type Phasors struct {
	At, WindowNs  int64
	Grid, Periods int
	Basis         PhasorBasis
	Ref           ChannelRef
	Streams       []PhasorStream
	Warnings      []string
}

// Phasors считает векторы каналов потоков на окне [At, At + N/f).
func (r *Result) Phasors(ctx context.Context, q PhasorQuery) (*Phasors, error) {
	grid, err := r.gridOf(q.Grid)
	if err != nil {
		return nil, err
	}
	if q.Periods == 0 {
		q.Periods = 1
	}
	switch {
	case len(q.Streams) == 0:
		return nil, fmt.Errorf("%w: нужен хотя бы один поток", ErrBadQuery)
	case len(q.Streams) > maxPhasorStreams:
		return nil, fmt.Errorf("%w: потоков больше %d", ErrBadQuery, maxPhasorStreams)
	case q.Periods < 1 || q.Periods > PhasorMaxPeriods:
		return nil, fmt.Errorf("%w: periods — от 1 до %d", ErrBadQuery, PhasorMaxPeriods)
	}
	win := int64(q.Periods) * 1_000_000_000 / int64(grid)
	p := &Phasors{At: q.At, WindowNs: win, Grid: grid, Periods: q.Periods, Basis: q.Basis}
	for _, st := range q.Streams {
		ps, err := r.phasorStream(ctx, &q, st, grid, win)
		if err != nil {
			return nil, err
		}
		p.Streams = append(p.Streams, *ps)
	}
	if err := p.reference(q.Ref); err != nil {
		return nil, err
	}
	p.warn()
	return p, nil
}

// maxPhasorStreams — предел потоков в запросе векторов.
const maxPhasorStreams = 32

// phasorStream считает векторы потока st.
func (r *Result) phasorStream(ctx context.Context, q *PhasorQuery, st, grid int, win int64) (*PhasorStream, error) {
	// Отсчёты по smpCnt могут отличаться от меток кадров на φ (до 0,5 с):
	// читается запас в секунду с каждой стороны только для этой шкалы.
	margin := int64(0)
	if q.Basis == BasisSmpCnt {
		margin = 1e9
	}
	s, err := r.readSamples(ctx, q.Open, st, q.At-margin, q.At+win+margin)
	if err != nil {
		return nil, err
	}
	m := &r.Streams[s.Data]
	scaled := s.Channels == channels92LE && !q.Raw
	ps := &PhasorStream{
		Stream: st, Data: s.Data, SvID: m.Key.SvID, Scaled: scaled, Synced: true,
		Channels: channelsOf(s.Channels, scaled),
		Expected: int(math.Round(float64(win) * float64(s.Rate) / 1e9)),
	}
	nan := func() []float64 {
		out := make([]float64, s.Channels)
		for c := range out {
			out[c] = math.NaN()
		}
		return out
	}
	ps.Mag, ps.Angle, ps.RawAngle = nan(), nan(), nan()
	ps.PhaseUs = math.NaN()
	if phi, ok := s.Phase(); ok {
		ps.PhaseUs = float64(phi) / 1e3
	}
	idx, ts := s.window(q.Basis, q.At, q.At+win)
	ps.Samples = len(idx)
	for k, i := range idx {
		if s.Sync[i] == 0 {
			ps.Synced = false
		}
		if k > 0 && !s.Continuous(i) || int(s.NCh[i]) < s.Channels {
			ps.Error = "в окне разрыв потока"
		}
	}
	switch {
	case ps.Samples == 0:
		ps.Error = "нет отсчётов в окне"
	case ps.Samples != ps.Expected && ps.Error == "":
		ps.Error = fmt.Sprintf("в окне %d отсчётов из %d", ps.Samples, ps.Expected)
	}
	if ps.Error != "" {
		return ps, nil
	}
	sc := scales(s.Channels, scaled)
	w := 2 * math.Pi * float64(grid) / 1e9
	for c := range s.Channels {
		var re, im float64
		for k, i := range idx {
			v := float64(s.Value(i, c)) * sc[c]
			a := w * float64(ts[k]-q.At)
			re += v * math.Cos(a)
			im -= v * math.Sin(a)
		}
		re, im = 2*re/float64(len(idx)), 2*im/float64(len(idx))
		ps.Mag[c] = math.Hypot(re, im) / math.Sqrt2
		ps.RawAngle[c] = math.Atan2(im, re) * 180 / math.Pi
	}
	return ps, nil
}

// window — отсчёты со временем шкалы basis в [from, to): индексы и время.
func (s *SampleSet) window(basis PhasorBasis, from, to int64) (idx []int, ts []int64) {
	for i := range s.TS {
		t := s.TS[i]
		if basis == BasisSmpCnt {
			var ok bool
			if t, ok = s.SmpTime(i); !ok {
				continue
			}
		}
		if t >= from && t < to {
			idx = append(idx, i)
			ts = append(ts, t)
		}
	}
	return idx, ts
}

// reference выбирает опорный канал и считает углы относительно него.
func (p *Phasors) reference(ref ChannelRef) error {
	si := 0
	if ref.Stream >= 0 {
		si = -1
		for k := range p.Streams {
			if p.Streams[k].Stream == ref.Stream {
				si = k
			}
		}
		if si < 0 {
			return fmt.Errorf("%w: опорного потока %d нет в запросе", ErrBadQuery, ref.Stream)
		}
	}
	rs := &p.Streams[si]
	ch, err := refChannel(ref.Channel, len(rs.Channels))
	if err != nil && len(rs.Channels) > 0 {
		return err
	}
	p.Ref = ChannelRef{Stream: rs.Stream, Channel: ch}
	base := math.NaN()
	if ch < len(rs.RawAngle) {
		base = rs.RawAngle[ch]
	}
	for k := range p.Streams {
		ps := &p.Streams[k]
		for c, a := range ps.RawAngle {
			ps.Angle[c] = wrapDeg(a - base)
		}
	}
	return nil
}

// wrapDeg приводит угол к (−180; 180]; NaN остаётся NaN.
func wrapDeg(a float64) float64 {
	a = math.Mod(a, 360)
	switch {
	case a <= -180:
		a += 360
	case a > 180:
		a -= 360
	}
	return a
}

// warn добавляет предупреждения: несинхронные потоки при нескольких MU,
// шкала меток кадров, нет опорного вектора.
func (p *Phasors) warn() {
	if len(p.Streams) > 1 {
		for k := range p.Streams {
			ps := &p.Streams[k]
			if !ps.Synced && ps.Samples > 0 {
				p.Warnings = append(p.Warnings, fmt.Sprintf(
					"углы между MU несравнимы: поток %d (%s) не синхронизирован (smpSynch = 0)", ps.Stream, ps.SvID,
				))
			}
		}
		if p.Basis == BasisFrame {
			p.Warnings = append(p.Warnings,
				"время отсчётов по меткам кадров: углы между MU включают разницу задержек MU и сети")
		}
	}
	for k := range p.Streams {
		ps := &p.Streams[k]
		if ps.Stream != p.Ref.Stream || p.Ref.Channel >= len(ps.Mag) {
			continue
		}
		if m := ps.Mag[p.Ref.Channel]; math.IsNaN(m) || m == 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf(
				"нет опорного вектора: поток %d, канал %d", ps.Stream, p.Ref.Channel+1,
			))
		}
		break
	}
}
