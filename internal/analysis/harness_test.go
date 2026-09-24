package analysis

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Тестовая обвязка для детекторов: кадры svtest записываются в pcap
// в памяти (метки в нс), читаются capture и сливаются capture.Merger, как
// в CLI, разбираются decode и подаются в Engine.

// run прогоняет файлы (по одному срезу кадров на файл) и возвращает
// результат. Имена файлов — file0.pcap, file1.pcap, …
func run(t testing.TB, cfg Config, files ...[]svtest.Packet) *Result {
	t.Helper()
	return runNamed(t, cfg, defaultNames(len(files)), files...)
}

// runNamed — run с заданными именами файлов (eth0, eth1, prp0…).
func runNamed(t testing.TB, cfg Config, names []string, files ...[]svtest.Packet) *Result {
	t.Helper()
	e := newTestEngine(cfg, names)
	feedFiles(t, e, files...)
	return e.Finish()
}

// newTestEngine создаёт движок с файлами names (например, чтобы задать
// e.spy до подачи кадров).
func newTestEngine(cfg Config, names []string) *Engine {
	infos := make([]FileInfo, len(names))
	for i, n := range names {
		infos[i] = FileInfo{Name: n}
	}
	return NewEngine(cfg, infos)
}

// feedFiles подаёт файлы в движок через pcap в памяти и Merger.
func feedFiles(t testing.TB, e *Engine, files ...[]svtest.Packet) {
	t.Helper()
	if err := e.run(context.Background(), pcapSource(t, files...)); err != nil {
		t.Fatal(err)
	}
}

// pcapSource записывает файлы в pcap (нс) в памяти и возвращает их слияние.
func pcapSource(t testing.TB, files ...[]svtest.Packet) capture.Source {
	t.Helper()
	srcs := make([]capture.Source, len(files))
	for i, pkts := range files {
		var buf bytes.Buffer
		if err := svtest.WritePcap(&buf, pkts, svtest.PcapOptions{Nanosecond: true}); err != nil {
			t.Fatal(err)
		}
		r, err := capture.NewReader(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		srcs[i] = r
	}
	return capture.NewMerger(srcs...)
}

func defaultNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("file%d.pcap", i)
	}
	return names
}

// feedOneByOne подаёт кадры src в движок по одному и вызывает after
// после каждого.
func feedOneByOne(t testing.TB, e *Engine, src capture.Source, after func()) {
	t.Helper()
	var df decode.Frame
	err := capture.Each(context.Background(), src, func(cf *capture.Frame) error {
		if df.Decode(cf.Data) != nil {
			e.Feed(cf, nil)
		} else {
			e.Feed(cf, &df)
		}
		after()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// eventsByCode группирует события результата по кодам.
func eventsByCode(res *Result) map[Code][]Event {
	m := make(map[Code][]Event)
	for i := range res.Events {
		ev := &res.Events[i]
		m[ev.Code] = append(m[ev.Code], *ev)
	}
	return m
}

// gotCodes возвращает коды с ненулевым счётчиком по возрастанию.
func gotCodes(res *Result) []Code {
	var codes []Code
	for c := Code(1); c < numCodes; c++ {
		if res.Counts[c] > 0 {
			codes = append(codes, c)
		}
	}
	return codes
}

// wantCodes проверяет, что в результате есть события ровно этих кодов
// (по Counts, без учёта числа событий); без кодов — событий нет.
func wantCodes(t testing.TB, res *Result, codes ...Code) {
	t.Helper()
	want := slices.Clone(codes)
	slices.Sort(want)
	want = slices.Compact(want)
	got := gotCodes(res)
	if !slices.Equal(got, want) {
		t.Errorf("коды событий %v, ожидаются %v", got, want)
		for i := range res.Events[:min(len(res.Events), 10)] {
			ev := &res.Events[i]
			t.Logf("  %s %s src=%v кадры %d–%d count=%d", ev.Code, ev.Stream.SvID, ev.Source,
				ev.StartFrame, ev.EndFrame, ev.Count)
		}
	}
}

// findStream возвращает метрики потока svID в источнике src или nil.
func findStream(res *Result, svID string, src Source) *StreamMetrics {
	for i := range res.Streams {
		m := &res.Streams[i]
		if m.Key.SvID == svID && m.Source == src {
			return m
		}
	}
	return nil
}

// mustStream — findStream с ошибкой теста, если потока нет.
func mustStream(t testing.TB, res *Result, svID string, src Source) *StreamMetrics {
	t.Helper()
	m := findStream(res, svID, src)
	if m == nil {
		t.Fatalf("нет потока %s в источнике %+v; потоки: %v", svID, src, streamList(res))
	}
	return m
}

func streamList(res *Result) []string {
	out := make([]string, 0, len(res.Streams))
	for i := range res.Streams {
		m := &res.Streams[i]
		out = append(out, fmt.Sprintf("%s/%x/%+v", m.Key.SvID, m.Key.Src, m.Source))
	}
	return out
}

// renumberSeq переписывает PRP SeqNr кадров (без FCS) так, чтобы он рос
// на кадр для каждой пары (LAN, src MAC), как у MU с несколькими svID
// [05, 6.1, 11.1]. Возвращает копию кадров.
func renumberSeq(pkts []svtest.Packet, start uint16) []svtest.Packet {
	type key struct {
		lan uint8
		src [6]byte
	}
	next := make(map[key]uint16)
	out := slices.Clone(pkts)
	for i := range out {
		p := &out[i]
		if p.Lan == 0 {
			continue
		}
		k := key{lan: p.Lan}
		copy(k.src[:], p.Data[6:12])
		seq, ok := next[k]
		if !ok {
			seq = start
		}
		next[k] = seq + 1
		p.Data = slices.Clone(p.Data)
		binary.BigEndian.PutUint16(p.Data[len(p.Data)-6:], seq)
		p.Seq = seq
	}
	return out
}

// spyFrame — кадр, увиденный наблюдателем dispatch.
type spyFrame struct {
	num     uint64
	ts      int64
	smpCnts []uint16
	tr      frameTransition // без указателей: Prev, Cur, ASDUs обнулены
	hasPrev bool
}

// spyLog — журнал dispatch по потокам (ключ — svID и источник).
type spyLog map[string][]spyFrame

func spyKey(svID string, src Source) string {
	return fmt.Sprintf("%s/%d/%d", svID, src.File, src.LAN)
}

// attachSpy подключает к движку наблюдателя dispatch.
func attachSpy(e *Engine) spyLog {
	log := spyLog{}
	e.spy = func(s *stream, tr *frameTransition) {
		f := spyFrame{num: tr.Cur.Num, ts: tr.Cur.TS, hasPrev: tr.Prev != nil}
		for k := range tr.ASDUs {
			f.smpCnts = append(f.smpCnts, tr.ASDUs[k].SmpCnt)
		}
		f.tr = *tr
		f.tr.Prev, f.tr.Cur, f.tr.PrevASDU, f.tr.ASDUs = nil, nil, nil, nil
		k := spyKey(s.key.SvID, s.src)
		log[k] = append(log[k], f)
	}
	return log
}
