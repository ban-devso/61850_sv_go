package analysis

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// CAPTURE_LOSS [02, 3.4], [05, 11.4], [PLAN 2.4, уточнения п. 2].

// attachTestGaps подключает временный классификатор разрывов группы
// «межпотоковые»: наблюдатель dispatch строит событие разрыва по приоритету
// [PLAN, уточнения п. 1] и отдаёт его в e.gapEvent, как gap.go. Нужен, пока
// классификатора группы «время» нет в пакете; после слияния с gap.go его
// следует убрать (иначе разрывы придут дважды).
func attachTestGaps(e *Engine) {
	cfg := &e.cfg
	e.spy = func(s *stream, tr *frameTransition) {
		if tr.Prev == nil || tr.Cur.Back || tr.Dt <= 0 {
			return
		}
		k := cfg.StreamLostK1
		if tr.NoASDU >= 2 {
			k = cfg.StreamLostKN
		}
		lost := float64(tr.Dt) > k*float64(tr.FrameDt)
		if !lost && tr.CntStep == 1 {
			return
		}
		code := CodeSmpCntGap
		sec := math.Round(float64(tr.Dt) / 1e9)
		switch {
		case !lost:
		case tr.HasSeq && tr.SeqGap <= int32(cfg.PublisherPauseSeqMax): //nolint:gosec // порог мал
			code = CodePublisherPause
		case sec >= 1 && math.Abs(float64(tr.Dt)-sec*1e9) < float64(cfg.WholeSecondTol.Nanoseconds()):
			code = CodeWholeSecondSkip
		default:
			code = CodeStreamLost
		}
		ev := tr.event(s, code)
		e.gapEvent(s, &ev)
	}
}

// runGaps — run с временным классификатором разрывов.
func runGaps(t testing.TB, cfg Config, files ...[]svtest.Packet) *Result {
	t.Helper()
	e := newTestEngine(cfg, defaultNames(len(files)))
	attachTestGaps(e)
	feedFiles(t, e, files...)
	return e.Finish()
}

// alignedStream — поток i без RCT (4000/1), который начинается в момент
// svtest.Epoch + start со smpCnt = 397·i: потоки одного файла начинаются
// одновременно, а прогрев (до переноса smpCnt) кончается у них в разное
// время. φ таких потоков различается на 397·i периодов, поэтому smpSynch = 0:
// SMPCNT0_PHASE в этих тестах не участвует.
func alignedStream(i, frames int, start time.Duration) svtest.StreamConfig {
	c := leStream(fmt.Sprintf("AMU%d", i+1), svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, byte(i)}, frames)
	c.StartSmpCnt = 397 * i
	c.Epoch = svtest.Epoch + start.Nanoseconds() - int64(c.StartSmpCnt)*1e9/4000
	c.Delay = 0
	c.SmpSynch = 0
	return c
}

// mixAligned — n потоков alignedStream в одном файле; defects[i] — дефекты
// потока i.
func mixAligned(n, frames int, defects map[int][]svtest.Defect) []svtest.Packet {
	streams := make([][]svtest.Packet, n)
	for i := range streams {
		streams[i] = svtest.Generate(alignedStream(i, frames, 0), defects[i]...)
	}
	return svtest.Mix(streams...)
}

// lossAt — DefectLoss n кадров с кадра at в потоках idx.
func lossAt(at, n int, idx ...int) map[int][]svtest.Defect {
	m := make(map[int][]svtest.Defect)
	for _, i := range idx {
		m[i] = []svtest.Defect{{Kind: svtest.DefectLoss, At: at, N: n}}
	}
	return m
}

func seq(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func ms(v float64) time.Duration { return time.Duration(v * float64(time.Millisecond)) }

func TestCaptureLoss(t *testing.T) {
	const frames = 12000 // 3 с
	at := svtest.Epoch
	tests := []struct {
		name  string
		files [][]svtest.Packet
		codes []Code
		// n — число событий по кодам.
		n map[Code]int
		// start — CAPTURE_LOSS с флагом артефакта старта.
		start int
	}{
		{
			name:  "чистый файл",
			files: [][]svtest.Packet{mixAligned(10, frames, nil)},
		},
		{
			name:  "потеря 2 мс у всех 10 потоков в первые 50 мс",
			files: [][]svtest.Packet{svtest.DropWindow(mixAligned(10, frames, nil), at+ms(20).Nanoseconds(), 2*time.Millisecond)},
			codes: []Code{CodeCaptureLoss},
			n:     map[Code]int{CodeCaptureLoss: 10},
			start: 10,
		},
		{
			name:  "потеря 2 мс у всех 10 потоков на 1,5 с",
			files: [][]svtest.Packet{svtest.DropWindow(mixAligned(10, frames, nil), at+ms(1500).Nanoseconds(), 2*time.Millisecond)},
			codes: []Code{CodeCaptureLoss},
			n:     map[Code]int{CodeCaptureLoss: 10},
		},
		{
			name:  "потеря одного кадра у всех 10 потоков — SMPCNT_GAP → CAPTURE_LOSS",
			files: [][]svtest.Packet{svtest.DropWindow(mixAligned(10, frames, nil), at+ms(1500).Nanoseconds()-1000, 250*time.Microsecond)},
			codes: []Code{CodeCaptureLoss},
			n:     map[Code]int{CodeCaptureLoss: 10},
		},
		{
			name:  "потеря у одного потока из 10 остаётся",
			files: [][]svtest.Packet{mixAligned(10, frames, lossAt(6000, 8, 3))},
			codes: []Code{CodeStreamLost},
			n:     map[Code]int{CodeStreamLost: 1},
		},
		{
			name:  "одновременно у 4 из 10 (< 50 %) остаются",
			files: [][]svtest.Packet{mixAligned(10, frames, lossAt(6000, 8, 0, 2, 4, 6))},
			codes: []Code{CodeStreamLost},
			n:     map[Code]int{CodeStreamLost: 4},
		},
		{
			name:  "одновременно у 5 из 10 (50 %) — CAPTURE_LOSS",
			files: [][]svtest.Packet{mixAligned(10, frames, lossAt(6000, 8, 1, 3, 5, 7, 9))},
			codes: []Code{CodeCaptureLoss},
			n:     map[Code]int{CodeCaptureLoss: 5},
		},
		{
			name: "разрывы у 5 из 10 не в одном окне 1 мс",
			files: [][]svtest.Packet{mixAligned(10, frames, map[int][]svtest.Defect{
				0: {{Kind: svtest.DefectLoss, At: 6000, N: 8}},
				1: {{Kind: svtest.DefectLoss, At: 6020, N: 8}},
				2: {{Kind: svtest.DefectLoss, At: 6040, N: 8}},
				3: {{Kind: svtest.DefectLoss, At: 6060, N: 8}},
				4: {{Kind: svtest.DefectLoss, At: 6080, N: 8}},
			})},
			codes: []Code{CodeStreamLost},
			n:     map[Code]int{CodeStreamLost: 5},
		},
		{
			name:  "оба потока файла из двух — CAPTURE_LOSS",
			files: [][]svtest.Packet{mixAligned(2, frames, lossAt(6000, 8, 0, 1))},
			codes: []Code{CodeCaptureLoss},
			n:     map[Code]int{CodeCaptureLoss: 2},
		},
		{
			name:  "единственный поток файла — не меньше 2 потоков",
			files: [][]svtest.Packet{mixAligned(1, frames, lossAt(6000, 8, 0))},
			codes: []Code{CodeStreamLost},
			n:     map[Code]int{CodeStreamLost: 1},
		},
		{
			name: "файлы сопоставляются раздельно",
			files: [][]svtest.Packet{
				svtest.DropWindow(mixAligned(10, frames, nil), at+ms(1500).Nanoseconds(), 2*time.Millisecond),
				mixAligned(10, frames, lossAt(6000, 8, 3)),
			},
			codes: []Code{CodeCaptureLoss, CodeStreamLost},
			n:     map[Code]int{CodeCaptureLoss: 10, CodeStreamLost: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runGaps(t, DefaultConfig(), tt.files...)
			wantCodes(t, res, tt.codes...)
			by := eventsByCode(res)
			for c, n := range tt.n {
				if len(by[c]) != n {
					t.Errorf("%s: %d событий, ожидается %d", c, len(by[c]), n)
				}
			}
			start := 0
			for _, ev := range by[CodeCaptureLoss] {
				if ev.Severity != Info {
					t.Errorf("CAPTURE_LOSS %s: серьёзность %s", ev.Stream.SvID, ev.Severity)
				}
				if ev.Flags&FlagStartArtifact != 0 {
					start++
				}
			}
			if start != tt.start {
				t.Errorf("артефактов старта %d, ожидается %d", start, tt.start)
			}
		})
	}
}

// TestCaptureLossPauses: секундные паузы у всех потоков не поглощаются
// [PLAN, уточнения п. 2]: PUBLISHER_PAUSE в eth0 и WHOLE_SECOND_SKIP в prp0.
func TestCaptureLossPauses(t *testing.T) {
	pause := []svtest.Defect{{Kind: svtest.DefectPause, At: 6000, Dur: time.Second}}
	var eth0, prp0 [][]svtest.Packet
	for i := range 6 {
		c := alignedStream(i, 16000, 0)
		c.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA}}
		eth0 = append(eth0, svtest.Generate(c, pause...))
		prp0 = append(prp0, svtest.Generate(alignedStream(i, 16000, 0), pause...))
	}
	tests := []struct {
		name string
		pkts []svtest.Packet
		code Code
	}{
		{"eth0", svtest.Mix(eth0...), CodePublisherPause},
		{"prp0", svtest.Mix(prp0...), CodeWholeSecondSkip},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runGaps(t, DefaultConfig(), tt.pkts)
			wantCodes(t, res, tt.code)
			if n := len(eventsByCode(res)[tt.code]); n != 6 {
				t.Errorf("%s: %d событий, ожидается 6", tt.code, n)
			}
		})
	}
}

// TestCaptureLossActive: знаменатель доли — потоки, начавшиеся до разрыва.
func TestCaptureLossActive(t *testing.T) {
	const frames = 16000
	build := func(lossFrame int) []svtest.Packet {
		var streams [][]svtest.Packet
		for i := range 4 {
			var d []svtest.Defect
			if i < 3 {
				d = []svtest.Defect{{Kind: svtest.DefectLoss, At: lossFrame, N: 8}}
			}
			streams = append(streams, svtest.Generate(alignedStream(i, frames, 0), d...))
		}
		for i := 4; i < 10; i++ {
			streams = append(streams, svtest.Generate(alignedStream(i, frames-8000, 2*time.Second)))
		}
		return svtest.Mix(streams...)
	}
	tests := []struct {
		name string
		loss int
		code Code
	}{
		{"3 из 4 потоков до старта остальных 6", 4000, CodeCaptureLoss},
		{"3 из 10 после старта остальных", 12000, CodeStreamLost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runGaps(t, DefaultConfig(), build(tt.loss))
			wantCodes(t, res, tt.code)
			if n := len(eventsByCode(res)[tt.code]); n != 3 {
				t.Errorf("%s: %d событий, ожидается 3", tt.code, n)
			}
		})
	}
}

// TestCaptureLossMetricsOrder: события по времени начала, метрики файла
// и потоков.
func TestCaptureLossMetricsOrder(t *testing.T) {
	at := svtest.Epoch
	pkts := mixAligned(10, 12000, nil)
	pkts = svtest.DropWindow(pkts, at+ms(10).Nanoseconds(), 2*time.Millisecond)
	pkts = svtest.DropWindow(pkts, at+ms(2200).Nanoseconds(), 3*time.Millisecond)
	res := runGaps(t, DefaultConfig(), pkts)
	wantCodes(t, res, CodeCaptureLoss)
	loss := eventsByCode(res)[CodeCaptureLoss]
	if len(loss) != 20 {
		t.Fatalf("CAPTURE_LOSS: %d событий, ожидается 20", len(loss))
	}
	if !slices.IsSortedFunc(loss, func(a, b Event) int { return int(a.StartTS - b.StartTS) }) {
		t.Error("CAPTURE_LOSS не по времени начала")
	}
	fc := res.Files[0].Capture
	if fc != (CaptureFileMetrics{Clusters: 2, Losses: 20, StartArtifact: true}) {
		t.Errorf("метрики файла %+v", fc)
	}
	for i := range res.Streams {
		m := &res.Streams[i]
		if m.Capture != (CaptureMetrics{Losses: 2, StartArtifact: true}) {
			t.Errorf("%s: метрики %+v", m.Key.SvID, m.Capture)
		}
	}
	for _, ev := range loss[:10] {
		if ev.Flags&FlagStartArtifact == 0 || ev.Dt < 2*time.Millisecond.Nanoseconds() {
			t.Errorf("%s: флаги %b, dt %d", ev.Stream.SvID, ev.Flags, ev.Dt)
		}
	}
}

// TestCaptureLossPendingBound: задержанных разрывов после прогрева —
// не больше окна, а не все разрывы файла.
func TestCaptureLossPendingBound(t *testing.T) {
	defects := map[int][]svtest.Defect{}
	for k := range 20 {
		defects[k%10] = append(defects[k%10], svtest.Defect{Kind: svtest.DefectLoss, At: 6000 + 211*k, N: 8})
	}
	pkts := mixAligned(10, 12000, defects)
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	attachTestGaps(e)
	peak := 0
	feedOneByOne(t, e, pcapSource(t, pkts), func() {
		fs := e.files[0]
		if fs.warming == 0 {
			peak = max(peak, len(fs.cross.pending))
		}
	})
	res := e.Finish()
	wantCodes(t, res, CodeStreamLost)
	if n := len(eventsByCode(res)[CodeStreamLost]); n != 20 {
		t.Errorf("STREAM_LOST: %d, ожидается 20", n)
	}
	if peak > 2 {
		t.Errorf("задержанных разрывов после прогрева до %d", peak)
	}
}

// TestCaptureLossCombined: объединённые потоки — отдельный псевдофайл
// со своим знаменателем и началом.
func TestCaptureLossCombined(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	attachTestGaps(e)
	feedFiles(t, e, svtest.Mix(
		svtest.Generate(ethStream("AMU1", macA, 10)),
		svtest.Generate(ethStream("AMU2", macB, 10)),
	))
	c1, c2 := e.combinedStream(e.order[0].ks), e.combinedStream(e.order[1].ks)
	for i := range 12000 {
		if i >= 6000 && i < 6008 {
			continue // потеря в обеих LAN у обоих потоков
		}
		for k, c := range []*stream{c1, c2} {
			fr := frameObs{Num: uint64(2*i + k + 1), TS: svtest.Epoch + int64(i)*250_000 + int64(k), NoASDU: 1}
			e.feedStream(c, &fr, []asduObs{{SmpCnt: uint16((1000*k + i) % 4000), SmpSynch: 1}})
			e.crossOnFileFrame(e.files[0], nil)
		}
	}
	res := e.Finish()
	wantCodes(t, res, CodeCaptureLoss)
	for _, ev := range eventsByCode(res)[CodeCaptureLoss] {
		if ev.Source != (Source{CombinedFile, LANAB}) || ev.Flags&FlagStartArtifact != 0 {
			t.Errorf("CAPTURE_LOSS %s: источник %+v, флаги %b", ev.Stream.SvID, ev.Source, ev.Flags)
		}
	}
	if n := len(eventsByCode(res)[CodeCaptureLoss]); n != 2 {
		t.Errorf("CAPTURE_LOSS: %d, ожидается 2", n)
	}
}
