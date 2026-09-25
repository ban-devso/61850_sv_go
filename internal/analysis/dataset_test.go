package analysis

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Группа «датасет, quality и HSR» (dataset.go) на потоке counterStream8k:
// 4000/1, 8 каналов, без RCT, 2 с; дефекты — с кадра 6000.

// qDefect — quality v канала ch (с 0; −1 — всех) с кадра at.
func qDefect(at, ch, v int) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectQuality, At: at, N: ch, Value: v}
}

// Биты quality [05, 2.1].
const (
	qInvalid      = 0x0002
	qQuestionable = 0x0003
	qReserved     = 0x0001
	qOverflow     = 0x0004
	qFailure      = 0x0040
	qOldData      = 0x0080
	qSubstituted  = 0x0400
	qTest         = 0x0800
	qOpBlocked    = 0x1000
	qDerived      = 0x2000
)

func TestDatasetClean(t *testing.T) {
	res := run(t, DefaultConfig(), svtest.Generate(counterStream8k()))
	wantCodes(t, res)
	m := mustStream(t, res, "AMU1", sFile).Dataset
	if m.Quality.ASDUs != 8000 || m.Quality.Invalid != 0 || m.Quality.Attrs.Any() ||
		m.Quality.Channels != nil || m.Quality.Derived != nil || m.SizeChanges != 0 || m.HSR != (HSRMetrics{}) {
		t.Errorf("метрики %+v", m)
	}
}

// qualityEvents возвращает события QUALITY по каналам.
func qualityEvents(res *Result) map[int32][]Event {
	out := make(map[int32][]Event)
	for _, e := range eventsByCode(res)[CodeQuality] {
		out[e.Channel] = append(out[e.Channel], e)
	}
	return out
}

func TestQualityEvents(t *testing.T) {
	tests := []struct {
		name    string
		defects []svtest.Defect
		// want — события по каналу: Before, After и Count.
		want map[int32][3]int64
	}{
		{"test канала 4", []svtest.Defect{qDefect(6000, 3, qTest)}, map[int32][3]int64{4: {0, qTest, 1}}},
		{"invalid", []svtest.Defect{qDefect(6000, 0, qInvalid)}, map[int32][3]int64{1: {0, qInvalid, 1}}},
		{"reserved как invalid", []svtest.Defect{qDefect(6000, 0, qReserved)}, map[int32][3]int64{1: {0, qReserved, 1}}},
		{"questionable", []svtest.Defect{qDefect(6000, 7, qQuestionable)}, map[int32][3]int64{8: {0, qQuestionable, 1}}},
		{"failure", []svtest.Defect{qDefect(6000, 1, qFailure)}, map[int32][3]int64{2: {0, qFailure, 1}}},
		{"oldData", []svtest.Defect{qDefect(6000, 1, qOldData)}, map[int32][3]int64{2: {0, qOldData, 1}}},
		{"substituted", []svtest.Defect{qDefect(6000, 1, qSubstituted)}, map[int32][3]int64{2: {0, qSubstituted, 1}}},
		{"operatorBlocked", []svtest.Defect{qDefect(6000, 1, qOpBlocked)}, map[int32][3]int64{2: {0, qOpBlocked, 1}}},
		// derived и прочие флаги — только метрики [02, 3.4].
		{"derived", []svtest.Defect{qDefect(6000, 3, qDerived)}, nil},
		{"overflow", []svtest.Defect{qDefect(6000, 3, qOverflow)}, nil},
		// Возврат в good события не даёт; invalid → questionable — смена
		// validity: подряд по каналу — одно событие-интервал.
		{
			"invalid → questionable → good",
			[]svtest.Defect{qDefect(5000, 0, qInvalid), qDefect(6000, 0, qQuestionable), qDefect(7000, 0, 0)},
			map[int32][3]int64{1: {0, qQuestionable, 2}},
		},
		// Флаг test, пропадающий и появляющийся снова, — интервал Count 2.
		{
			"test дважды",
			[]svtest.Defect{qDefect(5000, 2, qTest), qDefect(5500, 2, 0), qDefect(6000, 2, qTest)},
			map[int32][3]int64{3: {0, qTest, 2}},
		},
		// Флаг, который уже был, при появлении второго — событие по новому.
		{
			"test, затем failure",
			[]svtest.Defect{qDefect(5000, 2, qTest), qDefect(6000, 2, qTest|qFailure|qInvalid)},
			map[int32][3]int64{3: {0, qTest | qFailure | qInvalid, 2}},
		},
		// Снятие флага при сохранении другого — не событие.
		{
			"снятие test при failure",
			[]svtest.Defect{qDefect(5000, 2, qTest|qFailure), qDefect(6000, 2, qFailure)},
			map[int32][3]int64{3: {0, qTest | qFailure, 1}},
		},
		// Режим TEST MU [05, 2]: все каналы сразу — по событию на канал.
		{
			"test всех каналов",
			[]svtest.Defect{qDefect(6000, -1, qTest)},
			map[int32][3]int64{
				1: {0, qTest, 1}, 2: {0, qTest, 1}, 3: {0, qTest, 1}, 4: {0, qTest, 1},
				5: {0, qTest, 1}, 6: {0, qTest, 1}, 7: {0, qTest, 1}, 8: {0, qTest, 1},
			},
		},
		// Поток с первого кадра в test: событие на первом ASDU.
		{"test с начала", []svtest.Defect{qDefect(0, 5, qTest)}, map[int32][3]int64{6: {0, qTest, 1}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), tt.defects...))
			if tt.want == nil {
				wantCodes(t, res)
			} else {
				wantCodes(t, res, CodeQuality)
			}
			got := qualityEvents(res)
			if len(got) != len(tt.want) {
				t.Fatalf("каналов с событиями %d, ожидается %d", len(got), len(tt.want))
			}
			for ch, w := range tt.want {
				evs := got[ch]
				if len(evs) != 1 {
					t.Fatalf("канал %d: событий %d", ch, len(evs))
				}
				e := &evs[0]
				if e.Before != w[0] || e.After != w[1] || int64(e.Count) != w[2] || e.Severity != Warning {
					t.Errorf("канал %d: %s", ch, mxDescribe(e))
				}
			}
		})
	}
}

func TestQualityMetrics(t *testing.T) {
	pkts := svtest.Generate(counterStream8k(),
		qDefect(6000, 3, qDerived), qDefect(6000, 7, qDerived),
		qDefect(7000, 0, qInvalid|qTest), qDefect(7500, 1, qQuestionable))
	res := run(t, DefaultConfig(), pkts)
	q := mustStream(t, res, "AMU1", sFile).Dataset.Quality
	if q.ASDUs != 8000 || q.Invalid != 1000 || q.Questionable != 500 || q.Changes != 2 {
		t.Errorf("ASDU %d, invalid %d, questionable %d, событий %d", q.ASDUs, q.Invalid, q.Questionable, q.Changes)
	}
	if q.InvalidShare() != 1000.0/8000 || q.QuestionableShare() != 500.0/8000 {
		t.Errorf("доли %v %v", q.InvalidShare(), q.QuestionableShare())
	}
	var wantAttrs QualityCounts
	wantAttrs[QualityDerived] = 2000
	wantAttrs[QualityInvalid] = 1000
	wantAttrs[QualityTest] = 1000
	wantAttrs[QualityQuestionable] = 500
	if q.Attrs != wantAttrs {
		t.Errorf("признаки %v", q.Attrs)
	}
	if !slices.Equal(q.Derived, []int{4, 8}) {
		t.Errorf("derived %v", q.Derived)
	}
	var c1, c2, c4 QualityCounts
	c1[QualityInvalid], c1[QualityTest] = 1000, 1000
	c2[QualityQuestionable] = 500
	c4[QualityDerived] = 2000
	want := []QualityChannel{{1, c1}, {2, c2}, {4, c4}, {8, c4}}
	if !slices.Equal(q.Channels, want) {
		t.Errorf("по каналам %+v", q.Channels)
	}
	b, err := json.Marshal(&q)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); !strings.Contains(s, `"derived":2000`) || !strings.Contains(s, `"derived_channels":[4,8]`) {
		t.Errorf("JSON %s", s)
	}
}

func TestQualityText(t *testing.T) {
	res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), qDefect(6000, 3, qInvalid|qTest|qDerived)))
	evs := eventsByCode(res)[CodeQuality]
	if len(evs) != 1 {
		t.Fatalf("событий %d", len(evs))
	}
	want := "quality канала 4: good → invalid test derived (0x0000 → 0x2802), появилось: validity invalid, test"
	if msg := evs[0].Message(); msg != want {
		t.Errorf("текст %q\nожидается %q", msg, want)
	}
}

func TestDatasetSizeChange(t *testing.T) {
	ch := func(at, n int) svtest.Defect { return svtest.Defect{Kind: svtest.DefectChannels, At: at, Value: n} }
	t.Run("8 → 4 канала", func(t *testing.T) {
		res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), ch(6000, 4)))
		wantCodes(t, res, CodeDatasetSizeChange)
		evs := eventsByCode(res)[CodeDatasetSizeChange]
		if len(evs) != 1 || evs[0].Before != 64 || evs[0].After != 32 || evs[0].Severity != Error ||
			evs[0].StartFrame != 6001 {
			t.Fatalf("события %+v", evs)
		}
		want := "размер seqData 64 → 32 байт (8 → 4 канала) без смены confRev"
		if msg := evs[0].Message(); msg != want {
			t.Errorf("текст %q", msg)
		}
		if m := mustStream(t, res, "AMU1", sFile).Dataset; m.SizeChanges != 1 {
			t.Errorf("смен %d", m.SizeChanges)
		}
	})
	t.Run("туда и обратно", func(t *testing.T) {
		res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), ch(5000, 3), ch(6000, 8)))
		evs := eventsByCode(res)[CodeDatasetSizeChange]
		if len(evs) != 1 || evs[0].Count != 2 || evs[0].Before != 64 || evs[0].After != 64 {
			t.Fatalf("события %+v", evs)
		}
	})
	// Вместе с confRev — одно явление, событие CONFREV_CHANGE другой группы.
	t.Run("со сменой confRev", func(t *testing.T) {
		res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), ch(6000, 4),
			svtest.Defect{Kind: svtest.DefectConfRev, At: 6000, Value: 2}))
		if n := res.Counts[CodeDatasetSizeChange]; n != 0 {
			t.Errorf("DATASET_SIZE_CHANGE %d", n)
		}
	})
	// Новые каналы начинают с good: quality шаблона на них — событие.
	t.Run("новый канал в test", func(t *testing.T) {
		res := run(t, DefaultConfig(), svtest.Generate(counterStream8k(), ch(5000, 4),
			qDefect(5000, 6, qTest), ch(6000, 8)))
		wantCodes(t, res, CodeDatasetSizeChange, CodeQuality)
		got := qualityEvents(res)
		if len(got) != 1 || len(got[7]) != 1 || got[7][0].StartFrame != 6001 {
			t.Errorf("QUALITY %+v", got)
		}
	})
}

// hsrStream — counterStream8k с тегом HSR (LSDUsize верный).
func hsrStream() svtest.StreamConfig {
	c := counterStream8k()
	c.Template = &svtest.Frame{HSR: &svtest.HSR{Path: 1, LSDUSize: -1}}
	return c
}

func TestHSR(t *testing.T) {
	t.Run("верный LSDUsize", func(t *testing.T) {
		res := run(t, DefaultConfig(), svtest.Generate(hsrStream()))
		wantCodes(t, res)
		if m := mustStream(t, res, "AMU1", sFile).Dataset.HSR; m != (HSRMetrics{Frames: 8000, LaneB: 8000}) {
			t.Errorf("HSR %+v", m)
		}
	})
	t.Run("неверный LSDUsize в двух кадрах", func(t *testing.T) {
		pkts := svtest.Generate(hsrStream())
		for _, k := range []int{6000, 7000} {
			pkts = replaceFrame(pkts, k, func(f *svtest.Frame) { f.HSR = &svtest.HSR{LSDUSize: 10} })
		}
		res := run(t, DefaultConfig(), pkts)
		wantCodes(t, res, CodeHSRLSDUBad)
		evs := eventsByCode(res)[CodeHSRLSDUBad]
		if len(evs) != 1 || evs[0].Count != 2 || evs[0].Before != 10 || evs[0].Severity != Warning {
			t.Fatalf("события %+v", evs)
		}
		// Кадр 9-2LE с VLAN: от Path до конца — SeqNr 2 + EtherType 2 +
		// заголовок 8 + APDU; LSDUsize верного кадра — тот же.
		wantLSDU := len(pkts[0].Data) - 18
		if evs[0].After != int64(wantLSDU) {
			t.Errorf("ожидаемый LSDUsize %d, нужно %d", evs[0].After, wantLSDU)
		}
		if msg := evs[0].Message(); !strings.HasPrefix(msg, "неверный LSDUsize в теге HSR: 10, ожидается ") {
			t.Errorf("текст %q", msg)
		}
		m := mustStream(t, res, "AMU1", sFile).Dataset.HSR
		if m.Frames != 8000 || m.LSDUBad != 2 || m.LaneA != 2 || m.LaneB != 7998 {
			t.Errorf("HSR %+v", m)
		}
	})
	t.Run("кадр без валидных ASDU", func(t *testing.T) {
		pkts := replaceFrame(svtest.Generate(hsrStream()), 6000, func(f *svtest.Frame) {
			f.HSR = &svtest.HSR{LSDUSize: 10}
			f.ASDUs[0].FieldSize = map[byte]int{0x83: 2}
		})
		res := run(t, DefaultConfig(), pkts)
		evs := eventsByCode(res)[CodeHSRLSDUBad]
		if len(evs) != 1 || evs[0].Stream != (StreamKey{}) || evs[0].StartFrame != 6001 {
			t.Fatalf("события %+v", evs)
		}
	})
}

// Объединённый поток A+B quality не разбирает и событий группы не даёт:
// о смене уже сообщили потоки LAN.
func TestQualityPRPPair(t *testing.T) {
	c := mxStream()
	names, files := mxFiles(vPair, svtest.Generate(c, qDefect(6000, 0, qTest)))
	res := runNamed(t, DefaultConfig(), names, files...)
	wantCodes(t, res, CodeQuality)
	for _, src := range []Source{sEth0, sEth1} {
		if got := qualityEvents(res)[1]; len(got) != 2 {
			t.Fatalf("событий канала 1: %d", len(got))
		}
		if q := mustStream(t, res, "AMU1", src).Dataset.Quality; q.Attrs[QualityTest] != 6000 {
			t.Errorf("%+v: test %d", src, q.Attrs[QualityTest])
		}
	}
	if q := mustStream(t, res, "AMU1", sComb).Dataset.Quality; q.ASDUs != 0 {
		t.Errorf("объединённый поток: %+v", q)
	}
}
