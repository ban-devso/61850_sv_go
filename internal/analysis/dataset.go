package analysis

import (
	"encoding/json"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Группа «датасет, quality и HSR» [02, 3.1 п. 7–9, 3.4 P1]: QUALITY,
// DATASET_SIZE_CHANGE, HSR_LSDU_BAD и метрики quality и HSR. Файл
// принадлежит группе.
//
// Группа работает на кадре decode, а не в dispatch: quality и seqData в
// наблюдение кадра (frameObs, asduObs, буфер прогрева) не попадают, частота
// правилам группы не нужна. Поэтому хук вызывается из feedSV для каждой
// серии ASDU потока сразу при подаче кадра, в том числе в прогреве.
// Объединённый поток A+B кадров decode не получает: событий у него нет
// (их уже выдали потоки LAN [PLAN, уточнения п. 8]), метрики группы пусты.
//
// QUALITY (W) [02, 3.4], [05, 2.1] — по каналу seqData, сравнение со
// значимыми битами 0–13 quality предыдущего ASDU потока того же канала:
//
//   - validity сменилась на reserved, invalid или questionable (в том числе
//     invalid ↔ questionable); возврат в good события не даёт;
//   - появился (0 → 1) флаг test, operatorBlocked, source = substituted,
//     failure или oldData.
//
// Остальные флаги (overflow, outOfRange, badReference, oscillatory,
// inconsistent, inaccurate) и derived событий не дают — только метрики.
// До первого ASDU потока quality каналов считается good: поток, который
// с начала идёт с test или invalid, даёт событие на первом ASDU. При смене
// числа каналов новые каналы тоже начинают с good. Одно событие — канал
// и ASDU, где признаки появились: Channel — номер канала с 1, Before
// и After — quality до и после. Повторы подряд по тому же каналу сливает
// приёмник (sink.go: канал — часть ключа слияния QUALITY).
//
// DATASET_SIZE_CHANGE (E) — длина seqData ASDU отличается от предыдущего
// ASDU потока при том же confRev. Смена длины вместе с confRev — одно
// явление, событие о нём — CONFREV_CHANGE группы «конфигурация
// и идентификация»; здесь события нет (одно явление — одно событие
// [PLAN, уточнения п. 8]). Before и After — длина seqData до и после, байт.
//
// HSR_LSDU_BAD (W) [02, 3.1 п. 7], [05, 6.2] — LSDUsize тега HSR не равен
// числу байт от поля Path до конца кадра без FCS (decode.HSR.LSDUOK).
// Одно событие на кадр, на поток первой серии кадра (кадр без валидных
// ASDU — событие файла); Before — LSDUsize, After — ожидаемое значение.

// QualityAttr — признак quality в метриках [05, 2.1]: значение validity
// (кроме good) или флаг.
type QualityAttr uint8

// Признаки quality: validity reserved, invalid, questionable и флаги битов
// 2–13 по порядку битов.
const (
	QualityReserved QualityAttr = iota
	QualityInvalid
	QualityQuestionable
	QualityOverflow
	QualityOutOfRange
	QualityBadReference
	QualityOscillatory
	QualityFailure
	QualityOldData
	QualityInconsistent
	QualityInaccurate
	QualitySubstituted
	QualityTest
	QualityOperatorBlocked
	QualityDerived
	numQualityAttrs
)

// NumQualityAttrs — число признаков quality (для массивов счётчиков).
const NumQualityAttrs = int(numQualityAttrs)

// qualityAttrNames — имена признаков, как в [05, 2.1].
var qualityAttrNames = [numQualityAttrs]string{
	"reserved", "invalid", "questionable", "overflow", "outOfRange",
	"badReference", "oscillatory", "failure", "oldData", "inconsistent",
	"inaccurate", "substituted", "test", "operatorBlocked", "derived",
}

// String — имя признака: "invalid", "test"…
func (a QualityAttr) String() string {
	if a < numQualityAttrs {
		return qualityAttrNames[a]
	}
	return "unknown"
}

// qualityAttrs возвращает маску признаков (бит — QualityAttr) quality q.
func qualityAttrs(q decode.Quality) uint16 {
	m := uint16(q.Bits()>>2) << QualityOverflow //nolint:gosec // 12 бит флагов
	if v := q.Validity(); v != decode.ValidityGood {
		m |= 1 << (QualityReserved + QualityAttr(v) - 1)
	}
	return m
}

// qualityEventFlags — флаги, появление которых даёт QUALITY [02, 3.4].
const qualityEventFlags = decode.QualityTest | decode.QualityOperatorBlocked |
	decode.QualitySource | decode.QualityFailure | decode.QualityOldData

// qualityEvent сообщает, даёт ли переход quality канала p → q событие.
func qualityEvent(p, q decode.Quality) bool {
	if v := q.Validity(); v != decode.ValidityGood && v != p.Validity() {
		return true
	}
	return q&^p&qualityEventFlags != 0
}

// QualityCounts — число ASDU по признакам (индекс — QualityAttr). В JSON —
// объект с именами признаков.
type QualityCounts [NumQualityAttrs]uint64

// MarshalJSON — {"reserved": n, "invalid": n, …} по всем признакам.
func (c QualityCounts) MarshalJSON() ([]byte, error) { //nolint:gocritic // для полей-значений нужен приёмник-значение

	m := make(map[string]uint64, NumQualityAttrs)
	for i, n := range c {
		m[qualityAttrNames[i]] = n
	}
	return json.Marshal(m)
}

// Any сообщает, есть ли ненулевой счётчик.
func (c *QualityCounts) Any() bool { return *c != QualityCounts{} }

// QualityChannel — число ASDU с признаками quality одного канала.
type QualityChannel struct {
	Channel int           `json:"channel"` // номер канала seqData с 1
	ASDUs   QualityCounts `json:"asdus"`
}

// QualityMetrics — quality потока [02, 3.1 п. 9], [05, 2.1].
type QualityMetrics struct {
	// ASDUs — ASDU, у которых разобран quality (все валидные ASDU потока
	// LAN; у объединённого потока — 0).
	ASDUs uint64 `json:"asdus"`
	// Invalid и Questionable — ASDU, где хотя бы у одного канала validity
	// invalid или reserved (трактуется как invalid) / questionable.
	Invalid      uint64 `json:"invalid"`
	Questionable uint64 `json:"questionable"`
	// Attrs — ASDU, где признак есть хотя бы у одного канала.
	Attrs QualityCounts `json:"attrs"`
	// Channels — по каналам, только каналы, где признаки встречались.
	Channels []QualityChannel `json:"channels"`
	// Derived — номера каналов (с 1), где встречался derived (нейтраль,
	// вычисленная MU [05, 2]); derived событий не даёт.
	Derived []int `json:"derived_channels"`
	// Changes — событий QUALITY до агрегации.
	Changes uint64 `json:"changes"`
}

// InvalidShare — доля ASDU с invalid хотя бы в одном канале; 0 без ASDU.
func (m *QualityMetrics) InvalidShare() float64 { return qualityShare(m.Invalid, m.ASDUs) }

// QuestionableShare — доля ASDU с questionable хотя бы в одном канале.
func (m *QualityMetrics) QuestionableShare() float64 { return qualityShare(m.Questionable, m.ASDUs) }

func qualityShare(n, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) / float64(total)
}

// HSRMetrics — тег HSR кадров потока [05, 6.2].
type HSRMetrics struct {
	Frames  uint64 `json:"frames"`   // кадров с тегом HSR
	LSDUBad uint64 `json:"lsdu_bad"` // из них с неверным LSDUsize
	// LaneA и LaneB — кадров по LaneId пути (бит 0 поля Path: 0 — A, 1 — B).
	LaneA uint64 `json:"lane_a"`
	LaneB uint64 `json:"lane_b"`
}

// DatasetMetrics — метрики группы в StreamMetrics.Dataset.
type DatasetMetrics struct {
	// SizeChanges — смен длины seqData без смены confRev (событий
	// DATASET_SIZE_CHANGE до агрегации).
	SizeChanges uint64         `json:"size_changes"`
	Quality     QualityMetrics `json:"quality"`
	HSR         HSRMetrics     `json:"hsr"`
}

// datasetStream — состояние группы на уровне потока.
type datasetStream struct {
	// has — был ASDU; seqLen и confRev — длина seqData и confRev последнего.
	has     bool
	seqLen  int
	confRev uint32
	// q — значимые биты quality последнего ASDU по каналам; n — каналов
	// в нём (len(q) — наибольшее число каналов потока).
	q []decode.Quality
	n int
	// perCh — счётчики признаков по каналам; создаётся при первом
	// ненулевом quality (на чистом потоке не аллоцируется).
	perCh []QualityCounts

	m DatasetMetrics
}

// datasetOnSeries вызывается из feedSV для серии ASDU потока s кадра fr
// (asdus — ASDU серии в кадре decode, невалидные пропускаются).
func (e *Engine) datasetOnSeries(s *stream, fr *frameObs, asdus []decode.ASDU) {
	d := &s.dataset
	var attrs uint16
	for k := range asdus {
		if a := &asdus[k]; a.Valid {
			attrs |= d.onASDU(e, s, fr, a)
		}
	}
	fr.Quality = seriesQuality(attrs)
}

// Признаки quality точки ряда state [06, «Ряды»]: объединение по ASDU
// и каналам корзины (или кадра), по байту на корзину.
const (
	SeriesQInvalid      uint8 = 1 << iota // validity invalid
	SeriesQReserved                       // validity reserved (трактуется как invalid)
	SeriesQQuestionable                   // validity questionable
	SeriesQTest                           // test
	SeriesQSubstituted                    // source = substituted или operatorBlocked
	SeriesQFailure                        // failure или oldData
	// SeriesQDetail — overflow, outOfRange, badReference, oscillatory,
	// inconsistent или inaccurate (событий не дают).
	SeriesQDetail
	SeriesQDerived // derived (нейтраль, вычисленная MU)
)

// seriesQualityOf — бит SeriesQ* каждого признака QualityAttr.
var seriesQualityOf = [numQualityAttrs]uint8{
	QualityReserved:        SeriesQReserved,
	QualityInvalid:         SeriesQInvalid,
	QualityQuestionable:    SeriesQQuestionable,
	QualityOverflow:        SeriesQDetail,
	QualityOutOfRange:      SeriesQDetail,
	QualityBadReference:    SeriesQDetail,
	QualityOscillatory:     SeriesQDetail,
	QualityFailure:         SeriesQFailure,
	QualityOldData:         SeriesQFailure,
	QualityInconsistent:    SeriesQDetail,
	QualityInaccurate:      SeriesQDetail,
	QualitySubstituted:     SeriesQSubstituted,
	QualityTest:            SeriesQTest,
	QualityOperatorBlocked: SeriesQSubstituted,
	QualityDerived:         SeriesQDerived,
}

// seriesQuality сворачивает маску признаков (бит — QualityAttr) в биты
// SeriesQ*.
func seriesQuality(m uint16) uint8 {
	var q uint8
	if m == 0 {
		return 0
	}
	for a := range numQualityAttrs {
		if m&(1<<a) != 0 {
			q |= seriesQualityOf[a]
		}
	}
	return q
}

// onASDU проверяет размер датасета и quality каналов одного ASDU
// и возвращает маску его признаков (бит — QualityAttr).
func (d *datasetStream) onASDU(e *Engine, s *stream, fr *frameObs, a *decode.ASDU) uint16 {
	if d.has && len(a.SeqData) != d.seqLen && a.ConfRev == d.confRev {
		d.m.SizeChanges++
		ev := s.event(CodeDatasetSizeChange, nil, fr)
		ev.Before, ev.After = int64(d.seqLen), int64(len(a.SeqData))
		e.emit(&ev)
	}
	d.has, d.seqLen, d.confRev = true, len(a.SeqData), a.ConfRev

	n := a.Channels()
	if n != d.n {
		// Каналы, которых не было в предыдущем ASDU, начинают с good.
		if n > len(d.q) {
			d.q = append(d.q, make([]decode.Quality, n-len(d.q))...)
		}
		clear(d.q[min(n, d.n):])
		d.n = n
	}
	d.m.Quality.ASDUs++
	var attrs uint16
	for i := range n {
		q := a.Quality(i).Bits()
		p := d.q[i]
		if q|p == 0 {
			continue
		}
		if q != 0 {
			m := qualityAttrs(q)
			attrs |= m
			d.count(i, m)
		}
		if q != p {
			d.q[i] = q
			if qualityEvent(p, q) {
				d.m.Quality.Changes++
				ev := s.event(CodeQuality, nil, fr)
				ev.Channel = int32(i + 1) //nolint:gosec // каналов меньше 2³¹
				ev.Before, ev.After = int64(p), int64(q)
				e.emit(&ev)
			}
		}
	}
	if attrs != 0 {
		d.countASDU(attrs)
	}
	return attrs
}

// count учитывает признаки m канала i.
func (d *datasetStream) count(i int, m uint16) {
	if i >= len(d.perCh) {
		d.perCh = append(d.perCh, make([]QualityCounts, len(d.q)-len(d.perCh))...)
	}
	c := &d.perCh[i]
	for a := range numQualityAttrs {
		if m&(1<<a) != 0 {
			c[a]++
		}
	}
}

// countASDU учитывает признаки m ASDU (объединение по каналам).
func (d *datasetStream) countASDU(m uint16) {
	qm := &d.m.Quality
	for a := range numQualityAttrs {
		if m&(1<<a) != 0 {
			qm.Attrs[a]++
		}
	}
	if m&(1<<QualityReserved|1<<QualityInvalid) != 0 {
		qm.Invalid++
	}
	if m&(1<<QualityQuestionable) != 0 {
		qm.Questionable++
	}
}

// hsrLaneB — бит LaneId в поле Path тега HSR (0 — A, 1 — B) [05, 6.2].
const hsrLaneB = 0x1

// datasetOnHSR вызывается из feedSV один раз на кадр SV с тегом HSR: s —
// поток первой серии кадра, nil — в кадре нет валидных ASDU (событие файла).
func (e *Engine) datasetOnHSR(fs *fileState, s *stream, cf *capture.Frame, fr *frameObs, h *decode.HSR) {
	var ev Event
	if s != nil {
		m := &s.dataset.m.HSR
		m.Frames++
		if h.Path&hsrLaneB != 0 {
			m.LaneB++
		} else {
			m.LaneA++
		}
		if h.LSDUOK {
			return
		}
		m.LSDUBad++
		ev = s.event(CodeHSRLSDUBad, nil, fr)
	} else {
		if h.LSDUOK {
			return
		}
		ev = fs.event(CodeHSRLSDUBad, cf)
	}
	ev.Before, ev.After = int64(h.LSDUSize), int64(h.LSDUExpected)
	e.emit(&ev)
}

// fill заполняет метрики группы.
func (d *datasetStream) fill(m *DatasetMetrics) {
	*m = d.m
	for i := range d.perCh {
		c := &d.perCh[i]
		if !c.Any() {
			continue
		}
		m.Quality.Channels = append(m.Quality.Channels, QualityChannel{Channel: i + 1, ASDUs: *c})
		if c[QualityDerived] != 0 {
			m.Quality.Derived = append(m.Quality.Derived, i+1)
		}
	}
}
