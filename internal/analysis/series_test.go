package analysis

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

const (
	msNs  = int64(time.Millisecond)
	secNs = int64(time.Second)
)

// seriesFixture — анализ с рядами и индексом по pcap на диске: результат,
// пути файлов и их форматы для детального ряда.
type seriesFixture struct {
	res     *Result
	paths   []string
	formats []capture.Format
}

// runSeries анализирует файлы (каждый — pcap на диске) с Options.Series
// и Options.SeekIndex.
func runSeries(t testing.TB, files ...[]svtest.Packet) *seriesFixture {
	t.Helper()
	return runSeriesCfg(t, DefaultConfig(), files...)
}

// runSeriesCfg — runSeries с порогами cfg.
func runSeriesCfg(t testing.TB, cfg Config, files ...[]svtest.Packet) *seriesFixture {
	t.Helper()
	fx := &seriesFixture{}
	srcs := make([]capture.Source, len(files))
	infos := make([]FileInfo, len(files))
	opened := make([]*capture.File, len(files))
	for i, pkts := range files {
		name := "eth" + string(rune('0'+i)) + ".pcap"
		p := svtest.TempPcap(t, name, pkts)
		f, err := capture.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		opened[i], srcs[i], infos[i] = f, f, FileInfo{Name: name}
		fx.paths = append(fx.paths, p)
	}
	src := srcs[0]
	if len(srcs) > 1 {
		src = capture.NewMerger(srcs...)
	}
	res, err := RunWith(context.Background(), cfg, Options{Series: true, SeekIndex: true}, infos, src)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range opened {
		fx.formats = append(fx.formats, f.Format())
		_ = f.Close()
	}
	fx.res = res
	return fx
}

// open — FileOpener по файлам фикстуры.
func (fx *seriesFixture) open(file int, pos capture.Position) (*capture.File, error) {
	return capture.OpenAt(fx.paths[file], fx.formats[file], pos)
}

// stream — индекс потока svID с источником lan.
func (fx *seriesFixture) stream(t *testing.T, svID string, lan LAN) int {
	t.Helper()
	for i := range fx.res.Streams {
		if fx.res.Streams[i].Key.SvID == svID && fx.res.Streams[i].Source.LAN == lan {
			return i
		}
	}
	t.Fatalf("нет потока %s %v", svID, lan)
	return -1
}

func (fx *seriesFixture) query(t *testing.T, q SeriesQuery) *SeriesData {
	t.Helper()
	d, err := fx.res.Series(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.X) == 0 {
		t.Fatal("пустой ряд")
	}
	return d
}

// at возвращает индекс точки с X = x.
func at(t *testing.T, d *SeriesData, x int64) int {
	t.Helper()
	for i, v := range d.X {
		if v == x {
			return i
		}
	}
	t.Fatalf("нет точки %d (от %d с шагом %d)", x, d.X[0], d.LevelNs)
	return -1
}

func TestPickLevel(t *testing.T) {
	base := svtest.Epoch
	tests := []struct {
		name     string
		from, to int64
		px       int
		lvl      int
		step     int64
	}{
		{name: "0,5 с на 1000 точек — 1 мс", from: base, to: base + 500*msNs, px: 1000, lvl: 0, step: msNs},
		{name: "ровно 1000 корзин 1 мс", from: base, to: base + 999*msNs, px: 1000, lvl: 0, step: msNs},
		{name: "1001 корзина — 10 мс", from: base, to: base + 1000*msNs, px: 1000, lvl: 1, step: 10 * msNs},
		{name: "3 с — 10 мс", from: base, to: base + 3*secNs, px: 1000, lvl: 1, step: 10 * msNs},
		{name: "1 мин — 100 мс", from: base, to: base + 60*secNs, px: 1000, lvl: 2, step: 100 * msNs},
		{name: "10 мин — 1 с", from: base, to: base + 600*secNs, px: 1000, lvl: 3, step: secNs},
		{name: "1 ч на 1000 — объединение по 4 с", from: base, to: base + 3600*secNs, px: 1000, lvl: 3, step: 4 * secNs},
		{name: "10 с на 2 точки — по 10 с", from: base, to: base + 9*secNs, px: 2, lvl: 3, step: 5 * secNs},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lvl, step := pickLevel(tc.from, tc.to, tc.px)
			if lvl != tc.lvl || step != tc.step {
				t.Fatalf("уровень %d шаг %d, ожидалось %d и %d", lvl, step, tc.lvl, tc.step)
			}
			if n := floorDiv(tc.to, step) - floorDiv(tc.from, step) + 1; n > int64(tc.px) {
				t.Fatalf("точек %d > %d", n, tc.px)
			}
		})
	}
}

func TestSeriesDisabled(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	feedFiles(t, e, svtest.Generate(ethStream("AMU1", macA, 4000)))
	res := e.Finish()
	if res.HasSeries() || res.HasIndex(0) {
		t.Fatal("без Options ряды и индекс не строятся")
	}
	if _, err := res.Series(context.Background(), SeriesQuery{}); err == nil {
		t.Fatal("ожидалась ошибка ErrNoSeries")
	}
}

// pauseStream — поток LAN A 4000/1, φ = 100 мкс, 12 000 кадров за 4 с:
// пауза публикации 1 с после кадра 4000 (следующий кадр — через 1 с +
// 250 мкс), шаг smpCnt назад на 5 на кадре 10 000 (отсчёт 14 000 по
// времени) и smpSynch = 2 с кадра 11 000 (отсчёт 15 000).
func pauseStream() []svtest.Packet {
	c := ethStream("AMU9", macA, 12000)
	c.Delay = 100 * time.Microsecond
	return svtest.Generate(c,
		svtest.Defect{Kind: svtest.DefectPause, At: 4000, Dur: time.Second},
		svtest.Defect{Kind: svtest.DefectSmpCntBack, At: 10000, N: 5},
		svtest.Defect{Kind: svtest.DefectSmpSynch, At: 11000, Value: 2},
	)
}

// frameTS — метка отсчёта k потока pauseStream по времени (кадр i после
// паузы — отсчёт i + 4000), нс.
func frameTS(k int) int64 {
	return svtest.Epoch + int64(k)*250_000 + 100_000
}

func TestSeriesPyramid(t *testing.T) {
	fx := runSeries(t, pauseStream())
	s := fx.stream(t, "AMU9", LANA)
	pause := frameTS(8000) // первый кадр после паузы

	t.Run("dt 1 мс: норма и пауза", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt, From: pause - 500*msNs, To: pause + 200*msNs})
		if d.LevelNs != msNs {
			t.Fatalf("уровень %d", d.LevelNs)
		}
		i := at(t, d, floorDiv(pause, msNs)*msNs)
		if !d.Valid[i] || math.Abs(d.Max[i]-1_000_250) > 1 {
			t.Fatalf("корзина паузы: max %v valid %v", d.Max[i], d.Valid[i])
		}
		if d.Min[i] != 250 {
			t.Fatalf("в корзине паузы и три обычных dt: min %v", d.Min[i])
		}
		j := at(t, d, floorDiv(pause, msNs)*msNs+50*msNs)
		if !d.Valid[j] || d.Min[j] != 250 || d.Max[j] != 250 {
			t.Fatalf("обычная корзина: %v…%v", d.Min[j], d.Max[j])
		}
		k := at(t, d, floorDiv(pause, msNs)*msNs-300*msNs)
		if d.Valid[k] {
			t.Fatal("корзина внутри паузы должна быть пустой (null)")
		}
	})

	t.Run("уровни 10 мс и объединение 1 с", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt})
		if d.LevelNs != 10*msNs || len(d.X) > SeriesPxDefault {
			t.Fatalf("весь поток: шаг %d, точек %d", d.LevelNs, len(d.X))
		}
		mx := 0.0
		for i := range d.X {
			if d.Valid[i] {
				mx = max(mx, d.Max[i])
			}
		}
		if mx != 1_000_250 {
			t.Fatalf("max dt по потоку %v", mx)
		}
		d = fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt, Px: 2})
		if len(d.X) > 2 || d.LevelNs < secNs {
			t.Fatalf("px 2: шаг %d, точек %d", d.LevelNs, len(d.X))
		}
		d = fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt, From: svtest.Epoch, To: svtest.Epoch + 2*secNs - 1, Px: 20})
		if d.LevelNs != 100*msNs {
			t.Fatalf("2 с на 20 точек: шаг %d", d.LevelNs)
		}
	})

	t.Run("dev: шаг назад", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDev, From: frameTS(13990), To: frameTS(14010)})
		i := at(t, d, floorDiv(frameTS(14000), msNs)*msNs)
		// smpCnt 1999 → 1995 (ожидался 2000, дан на 5 меньше): dev −4.
		if d.Min[i] != -4 || d.Max[i] != 0 {
			t.Fatalf("dev в корзине шага назад: %v…%v", d.Min[i], d.Max[i])
		}
		j := at(t, d, floorDiv(frameTS(13992), msNs)*msNs)
		if d.Min[j] != 0 || d.Max[j] != 0 {
			t.Fatalf("dev в норме: %v…%v", d.Min[j], d.Max[j])
		}
	})

	t.Run("phase", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricPhase, From: frameTS(100), To: frameTS(200)})
		for i := range d.X {
			if !d.Valid[i] || math.Abs(d.Min[i]-100) > 1 || math.Abs(d.Max[i]-100) > 1 {
				t.Fatalf("φ в точке %d: %v…%v", i, d.Min[i], d.Max[i])
			}
		}
	})

	t.Run("state", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricState})
		first, last := d.Sync[0], d.Sync[len(d.Sync)-1]
		if first != 1 || last != 2 {
			t.Fatalf("smpSynch: первая точка %d, последняя %d", first, last)
		}
		i := at(t, d, floorDiv(frameTS(6000), 10*msNs)*10*msNs)
		if d.Sync[i] != -1 || d.LanA[i] != 0 {
			t.Fatalf("пауза: sync %d lan_a %d", d.Sync[i], d.LanA[i])
		}
		if d.LanA[0] != 1 || d.LanB[0] != 0 {
			t.Fatalf("поток LAN A: lan_a %d lan_b %d", d.LanA[0], d.LanB[0])
		}
	})
}

func TestSeriesStateNoPRP(t *testing.T) {
	// Поток без RCT (prp0): наличие кадров LAN не определено — null.
	fx := runSeries(t, svtest.Generate(leStream("AMU2", macA, 4000)))
	d := fx.query(t, SeriesQuery{Stream: fx.stream(t, "AMU2", LANNone), Metric: MetricState})
	for i := range d.X {
		if d.LanA[i] != -1 || d.LanB[i] != -1 {
			t.Fatalf("точка %d: lan_a %d lan_b %d", i, d.LanA[i], d.LanB[i])
		}
	}
	if d.Sync[0] != 1 {
		t.Fatalf("sync %d", d.Sync[0])
	}
}

func TestSeriesCombinedState(t *testing.T) {
	// Пара файлов eth0/eth1: в LAN B потеряны кадры 2000…2399 (100 мс).
	c := svtest.StreamLE("AMU1", 8000)
	c.Src = macA
	pkts := svtest.Generate(c, svtest.Defect{Kind: svtest.DefectLoss, At: 2000, N: 400, Lan: svtest.LanB})
	eth0, eth1, _ := svtest.SplitPRP(pkts)
	fx := runSeries(t, eth0, eth1)
	s := fx.stream(t, "AMU1", LANAB)
	d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricState, From: frameTS(1900), To: frameTS(2500)})
	i := at(t, d, floorDiv(frameTS(2200), msNs)*msNs)
	if d.LanA[i] != 1 || d.LanB[i] != 0 || d.Sync[i] != 1 {
		t.Fatalf("потеря в LAN B: lan_a %d lan_b %d sync %d", d.LanA[i], d.LanB[i], d.Sync[i])
	}
	j := at(t, d, floorDiv(frameTS(1950), msNs)*msNs)
	if d.LanA[j] != 1 || d.LanB[j] != 1 {
		t.Fatalf("норма: lan_a %d lan_b %d", d.LanA[j], d.LanB[j])
	}
	// Объединённый поток детального ряда не имеет: ответ по пирамиде.
	d, err := fx.res.Series(context.Background(), SeriesQuery{
		Stream: s, Metric: MetricDt, From: frameTS(2000), To: frameTS(2010), Open: fx.open,
	})
	if err != nil || d.LevelNs != msNs {
		t.Fatalf("объединённый поток: %v, шаг %d", err, d.LevelNs)
	}
}

func TestSeriesDetail(t *testing.T) {
	fx := runSeries(t, pauseStream())
	s := fx.stream(t, "AMU9", LANA)
	if !fx.res.HasIndex(0) {
		t.Fatal("нет индекса смещений")
	}
	// Интервал 2 мс после паузы: 0,002 мкс на точку < 1 мс — детальный ряд.
	from, to := frameTS(8000)-1*msNs, frameTS(8000)+1*msNs
	d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt, From: from, To: to, Open: fx.open})
	if d.LevelNs != 0 {
		t.Fatalf("ожидался детальный ряд, шаг %d", d.LevelNs)
	}
	if len(d.X) != 5 || d.X[0] != frameTS(8000) {
		t.Fatalf("кадры %v", d.X)
	}
	// Кадр 4001 файла — первый после паузы (кадры 1…4000 до неё).
	if d.Frame[0] != 4001 || !d.Valid[0] || d.Min[0] != 1_000_250 || d.Max[0] != d.Min[0] {
		t.Fatalf("кадр паузы: номер %d dt %v valid %v", d.Frame[0], d.Min[0], d.Valid[0])
	}
	if d.Min[1] != 250 || d.Frame[1] != 4002 {
		t.Fatalf("следующий кадр: номер %d dt %v", d.Frame[1], d.Min[1])
	}

	t.Run("state и dev", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDev, From: frameTS(13999), To: frameTS(14001), Open: fx.open})
		if d.LevelNs != 0 || len(d.X) != 3 || d.Min[1] != -4 || d.Min[0] != 0 {
			t.Fatalf("dev: шаг %d, %v", d.LevelNs, d.Min)
		}
		d = fx.query(t, SeriesQuery{Stream: s, Metric: MetricState, From: frameTS(14999), To: frameTS(15000), Open: fx.open})
		if len(d.Sync) != 2 || d.Sync[0] != 1 || d.Sync[1] != 2 || d.LanA[0] != 1 || d.LanB[0] != 0 {
			t.Fatalf("state: %v %v %v", d.Sync, d.LanA, d.LanB)
		}
		d = fx.query(t, SeriesQuery{Stream: s, Metric: MetricPhase, From: frameTS(100), To: frameTS(101), Open: fx.open})
		if !d.Valid[0] || d.Min[0] != 100 {
			t.Fatalf("φ: %v", d.Min)
		}
	})

	t.Run("широкий интервал — пирамида", func(t *testing.T) {
		d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt, From: from, To: from + 2*secNs, Open: fx.open})
		if d.LevelNs == 0 {
			t.Fatal("2 с на 1000 точек — не детальный ряд")
		}
	})
}

// BenchmarkEngineFeedSeries — BenchmarkEngineFeed с рядами и индексом:
// требование — 0 аллокаций на кадр.
func BenchmarkEngineFeedSeries(b *testing.B) {
	benchmarkEngineFeed(b, Options{Series: true, SeekIndex: true})
}

// BenchmarkSeries — запросы ряда по потоку 4000/1 длиной 60 с: весь поток,
// 1 с на 1000 точек, state на 4000 точек и детальный ряд 10 мс по файлу.
func BenchmarkSeries(b *testing.B) {
	fx := runSeries(b, svtest.Generate(ethStream("AMU1", macA, 240_000)))
	mid := svtest.Epoch + 30*secNs
	for _, tc := range []struct {
		name string
		q    SeriesQuery
	}{
		{"весь поток", SeriesQuery{Metric: MetricDt}},
		{"1 с на 1000 точек", SeriesQuery{Metric: MetricPhase, From: mid, To: mid + secNs}},
		{"state 60 с на 4000", SeriesQuery{Metric: MetricState, Px: SeriesPxMax}},
		{"детальный 10 мс", SeriesQuery{Metric: MetricDt, From: mid, To: mid + 10*msNs, Open: fx.open}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				d, err := fx.res.Series(context.Background(), tc.q)
				if err != nil || len(d.X) == 0 {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSeriesQuality(t *testing.T) {
	// Поток 4000/1 на 3 с: с кадра 4000 канал 2 (с 0) — test, с кадра 8000
	// все каналы — validity reserved и derived.
	c := ethStream("AMU5", macA, 12000)
	fx := runSeries(t, svtest.Generate(c,
		svtest.Defect{Kind: svtest.DefectQuality, At: 4000, N: 2, Value: 0x0800},
		svtest.Defect{Kind: svtest.DefectQuality, At: 8000, N: -1, Value: 0x2001},
	))
	s := fx.stream(t, "AMU5", LANA)
	x := fx.res.Streams[s].FirstTS
	ts := func(k int) int64 { return x + int64(k)*250_000 }
	bucket := func(k int) int64 { return floorDiv(ts(k), msNs) * msNs }

	d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricState, From: ts(3990), To: ts(4010)})
	if d.LevelNs != msNs || len(d.Quality) != len(d.X) {
		t.Fatalf("уровень %d, quality %d точек из %d", d.LevelNs, len(d.Quality), len(d.X))
	}
	if q := d.Quality[at(t, d, bucket(3992))]; q != 0 {
		t.Fatalf("до дефекта quality %#x", q)
	}
	if q := d.Quality[at(t, d, bucket(4004))]; q != int16(SeriesQTest) {
		t.Fatalf("test: quality %#x", q)
	}

	// Точки по 1 с: [0; 1 с) чистая, [1 с; 2 с) — test, дальше quality всех
	// каналов 0x2001 (test канала 2 заменён).
	d = fx.query(t, SeriesQuery{Stream: s, Metric: MetricState, From: ts(0), To: ts(11999), Px: 4})
	want := int16(SeriesQReserved | SeriesQDerived)
	if d.LevelNs != secNs || d.Quality[0] != 0 || d.Quality[1] != int16(SeriesQTest) || d.Quality[2] != want {
		t.Fatalf("по 1 с: шаг %d, quality %v", d.LevelNs, d.Quality)
	}

	// Детальный ряд — признаки кадра.
	d = fx.query(t, SeriesQuery{Stream: s, Metric: MetricState, From: ts(7999), To: ts(8000), Open: fx.open})
	if d.LevelNs != 0 || len(d.Quality) != 2 || d.Quality[0] != int16(SeriesQTest) || d.Quality[1] != want {
		t.Fatalf("детальный ряд: шаг %d, quality %v", d.LevelNs, d.Quality)
	}

	// У потока без признаков массив признаков не создаётся.
	clean := runSeries(t, svtest.Generate(ethStream("AMU6", macA, 4000)))
	if l := &clean.res.series[0].levels[0]; l.qa != nil {
		t.Fatal("у потока без признаков quality создан массив признаков")
	}
	d = clean.query(t, SeriesQuery{Stream: 0, Metric: MetricState})
	for i, q := range d.Quality {
		if q != 0 && q != -1 {
			t.Fatalf("чистый поток, точка %d: %#x", i, q)
		}
	}
}

func TestSeriesQualityBits(t *testing.T) {
	for _, tc := range []struct {
		attrs []QualityAttr
		want  uint8
	}{
		{nil, 0},
		{[]QualityAttr{QualityInvalid}, SeriesQInvalid},
		{[]QualityAttr{QualityReserved, QualityQuestionable}, SeriesQReserved | SeriesQQuestionable},
		{[]QualityAttr{QualityOperatorBlocked}, SeriesQSubstituted},
		{[]QualityAttr{QualityOldData, QualityFailure}, SeriesQFailure},
		{[]QualityAttr{QualityOverflow, QualityInaccurate}, SeriesQDetail},
		{[]QualityAttr{QualityDerived, QualityTest}, SeriesQDerived | SeriesQTest},
	} {
		var m uint16
		for _, a := range tc.attrs {
			m |= 1 << a
		}
		if got := seriesQuality(m); got != tc.want {
			t.Errorf("%v: %#x, ожидалось %#x", tc.attrs, got, tc.want)
		}
	}
}
