package analysis

import (
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Общие хелперы каркаса для групп детекторов: построение событий,
// приёмник, объединённый поток.

func TestEventHelpers(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	log := attachSpy(e)
	feedFiles(t, e, svtest.Generate(ethStream("AMU1", macA, 20)))
	e.Finish()
	s := e.order[0]
	if len(log) != 1 {
		t.Fatalf("журнал dispatch: %d потоков", len(log))
	}

	prev := frameObs{Num: 10, TS: 1000}
	cur := frameObs{Num: 12, TS: 3000}
	tr := frameTransition{Prev: &prev, Cur: &cur, Dt: 2000, SeqGap: 1, HasSeq: true}
	ev := tr.event(s, CodeStreamLost)
	want := Event{
		Stream: s.key, Source: Source{0, LANA}, Code: CodeStreamLost, Severity: Error,
		StartFrame: 10, EndFrame: 12, StartTS: 1000, EndTS: 3000, Count: 1, Dt: 2000, SeqGap: 1,
	}
	if ev != want {
		t.Errorf("tr.event = %+v, ожидается %+v", ev, want)
	}
	one := s.event(CodeSyncChange, nil, &cur)
	if one.StartFrame != 12 || one.EndFrame != 12 || one.Severity != Error || one.Count != 1 {
		t.Errorf("s.event одного кадра = %+v", one)
	}
	fev := e.files[0].event(CodeCaptureTimeBack, &capture.Frame{Num: 5, TS: 77})
	if fev.Source != (Source{File: 0}) || fev.StartFrame != 5 || fev.EndTS != 77 || fev.Severity != Warning {
		t.Errorf("fs.event = %+v", fev)
	}
}

func TestSink(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxEvents = 1
	e := newTestEngine(cfg, defaultNames(1))
	feedFiles(t, e, svtest.Generate(ethStream("AMU1", macA, 20)))
	s := e.order[0]
	ev := s.event(CodeDuplicate, nil, &s.prevFrame)
	e.emit(&ev)
	ev.Count = 5
	e.emit(&ev) // сливается с первым: тот же поток, код и кадры
	gap := s.event(CodeStreamLost, nil, &s.prevFrame)
	// Разрыв после первых 50 мс файла — не артефакт старта [PLAN, уточнения п. 9].
	gap.StartTS = e.files[0].firstTS + cfg.StartArtifact.Nanoseconds()
	gap.EndTS = gap.StartTS
	e.gapEvent(s, &gap) // заготовка cross.go пропускает сразу
	res := e.Finish()

	if len(res.Events) != 1 || !res.Overflow || res.Events[0].Count != 6 {
		t.Errorf("событий %d, переполнение %v; ожидается 1 (Count 6) и true", len(res.Events), res.Overflow)
	}
	if res.Counts[CodeDuplicate] != 6 || res.Counts[CodeStreamLost] != 1 {
		t.Errorf("счётчики DUPLICATE %d, LOST %d; ожидается 6 и 1",
			res.Counts[CodeDuplicate], res.Counts[CodeStreamLost])
	}
	wantCodes(t, res, CodeDuplicate, CodeStreamLost)
	if by := eventsByCode(res); len(by[CodeDuplicate]) != 1 || len(by[CodeStreamLost]) != 0 {
		t.Errorf("eventsByCode: %v", by)
	}
}

// TestCombinedStream: точка подключения объединённого потока — поток
// создаётся один раз, проходит прогрев и dispatch и попадает в метрики.
func TestCombinedStream(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	log := attachSpy(e)
	feedFiles(t, e, svtest.Generate(ethStream("AMU1", macA, 10)))
	ks := e.order[0].ks
	c := e.combinedStream(ks)
	if e.combinedStream(ks) != c || !c.combined || c.src != (Source{CombinedFile, LANAB}) {
		t.Fatalf("объединённый поток: %+v", c.src)
	}
	for i := range 5000 {
		fr := frameObs{Num: uint64(i + 1), TS: svtest.Epoch + int64(i)*250_000, NoASDU: 1, HasRCT: true, LAN: LANA}
		e.feedStream(c, &fr, []asduObs{{SmpCnt: uint16((3990 + i) % 4000)}})
		if i == 5 && e.watermark(&e.comb) != svtest.Epoch {
			t.Errorf("водяной знак объединённых %d во время прогрева", e.watermark(&e.comb))
		}
	}
	res := e.Finish()
	m := mustStream(t, res, "AMU1", Source{CombinedFile, LANAB})
	if m.Frames != 5000 || m.Rate != 4000 || m.RateBy != RateWrap {
		t.Errorf("объединённый поток: кадров %d, частота %d (%d)", m.Frames, m.Rate, m.RateBy)
	}
	if got := len(log[spyKey("AMU1", Source{CombinedFile, LANAB})]); got != 5000 {
		t.Errorf("dispatch объединённого потока: %d кадров", got)
	}
	if e.comb.warming != 0 || e.watermark(&e.comb) != svtest.Epoch+4999*250_000 {
		t.Errorf("псевдофайл объединённых: прогрев %d, водяной знак %d", e.comb.warming, e.watermark(&e.comb))
	}
}
