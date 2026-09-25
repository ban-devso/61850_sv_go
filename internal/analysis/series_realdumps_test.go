//go:build realdumps

package analysis

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/capture"
)

// realSeries анализирует реальные дампы с рядами и индексом и возвращает
// результат и FileOpener по этим файлам.
func realSeries(t *testing.T, paths ...string) (*Result, FileOpener, int64) {
	t.Helper()
	files := make([]*capture.File, len(paths))
	srcs := make([]capture.Source, len(paths))
	infos := make([]FileInfo, len(paths))
	full := make([]string, len(paths))
	var size int64
	for i, p := range paths {
		full[i] = filepath.Join(realDir, p)
		f, err := capture.Open(full[i])
		if err != nil {
			t.Fatal(err)
		}
		files[i], srcs[i], infos[i] = f, f, FileInfo{Name: filepath.Base(p)}
		size += f.Size()
	}
	src := srcs[0]
	if len(srcs) > 1 {
		src = capture.NewMerger(srcs...)
	}
	res, err := RunWith(context.Background(), DefaultConfig(), Options{Series: true, SeekIndex: true}, infos, src)
	if err != nil {
		t.Fatal(err)
	}
	formats := make([]capture.Format, len(files))
	for i, f := range files {
		formats[i] = f.Format()
		_ = f.Close()
	}
	open := func(file int, pos capture.Position) (*capture.File, error) {
		return capture.OpenAt(full[file], formats[file], pos)
	}
	return res, open, size
}

// TestSeriesRealPause — секундная пауза AMU9 на паре eth0/eth1
// vodovod 01_48_22 (кадр 50107 eth0, dt 1000,448 мс [05, 11.3]) видна
// в пирамиде dt и в детальном ряде.
func TestSeriesRealPause(t *testing.T) {
	res, open, _ := realSeries(t,
		"vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap",
		"vodovod/RAS/dumps/eth1_dump_01_48_22_01-11-2022.pcap")
	s := -1
	for i := range res.Streams {
		m := &res.Streams[i]
		if m.Key.SvID == "AMU9" && m.Source.File == 0 && m.Source.LAN == LANA {
			s = i
		}
	}
	if s < 0 {
		t.Fatal("нет потока AMU9 в eth0")
	}
	var ts int64
	for i := range res.Events {
		ev := &res.Events[i]
		if ev.Stream.SvID == "AMU9" && ev.Source.File == 0 && ev.EndFrame == 50107 {
			ts = ev.EndTS
		}
	}
	if ts == 0 {
		t.Fatal("нет события паузы AMU9 на кадре 50107")
	}
	ctx := context.Background()

	d, err := res.Series(ctx, SeriesQuery{Stream: s, Metric: MetricDt})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range d.X {
		if d.Valid[i] && d.Max[i] > 1_000_000 && d.X[i] <= ts && ts < d.X[i]+d.LevelNs {
			found = true
			t.Logf("весь поток: шаг %d мс, точек %d, корзина паузы max %.3f мкс",
				d.LevelNs/1e6, len(d.X), d.Max[i])
		}
	}
	if !found {
		t.Fatal("пауза не видна в пирамиде всего потока")
	}

	d, err = res.Series(ctx, SeriesQuery{Stream: s, Metric: MetricDt, From: ts - 200*1e6, To: ts + 200*1e6})
	if err != nil || d.LevelNs != 1e6 {
		t.Fatalf("400 мс: %v, шаг %d", err, d.LevelNs)
	}
	i := int((ts/1e6)*1e6-d.X[0]) / 1e6
	if !d.Valid[i] || d.Max[i] < 1_000_400 || d.Max[i] > 1_000_500 {
		t.Fatalf("корзина 1 мс паузы: %v %v", d.Max[i], d.Valid[i])
	}

	d, err = res.Series(ctx, SeriesQuery{Stream: s, Metric: MetricDt, From: ts - 5e5, To: ts + 5e5, Open: open})
	if err != nil || d.LevelNs != 0 {
		t.Fatalf("детальный ряд: %v, шаг %d", err, d.LevelNs)
	}
	for k := range d.X {
		if d.Frame[k] == 50107 {
			if !d.Valid[k] || d.Min[k] < 1_000_400 || d.Min[k] > 1_000_500 {
				t.Fatalf("кадр 50107: dt %v", d.Min[k])
			}
			t.Logf("детальный ряд: %d кадров, кадр 50107 dt %.3f мкс", len(d.X), d.Min[k])
			return
		}
	}
	t.Fatalf("в детальном ряде нет кадра 50107: %v", d.Frame)
}

// TestSeriesRealQuality — xun.pcap: у AME21 quality reserved во всех
// каналах с первого ASDU — во всех точках ряда state бит reserved; у
// прочих потоков признаков нет.
func TestSeriesRealQuality(t *testing.T) {
	res, open, _ := realSeries(t, "xun.pcap")
	ctx := context.Background()
	found := false
	for i := range res.Streams {
		m := &res.Streams[i]
		d, err := res.Series(ctx, SeriesQuery{Stream: i, Metric: MetricState})
		if err != nil {
			t.Fatal(err)
		}
		want := int16(0)
		if m.Key.SvID == "AME21" {
			want = int16(SeriesQReserved)
		}
		for k, q := range d.Quality {
			if q != -1 && q != want {
				t.Fatalf("%s, точка %d: quality %#x, ожидалось %#x", m.Key.SvID, k, q, want)
			}
		}
		if m.Key.SvID != "AME21" {
			continue
		}
		found = true
		dd, err := res.Series(ctx, SeriesQuery{
			Stream: i, Metric: MetricState, From: m.FirstTS, To: m.FirstTS + 2e6, Open: open,
		})
		if err != nil || dd.LevelNs != 0 || len(dd.Quality) == 0 || dd.Quality[0] != want {
			t.Fatalf("детальный ряд AME21: %v, шаг %d, quality %v", err, dd.LevelNs, dd.Quality)
		}
	}
	if !found {
		t.Fatal("нет потока AME21")
	}
}

// TestSeriesRealMemory — память пирамид рядов на реальных дампах: все
// 71 файл одним вызовом, самый большой файл и xun.pcap (quality reserved
// у AME21 — ряды с признаками quality); цель — не больше ~60 МБ на 1 ГБ
// дампа [PLAN 4.1].
func TestSeriesRealMemory(t *testing.T) {
	all := realFiles(t)
	biggest, bsize := "", int64(0)
	for _, p := range all {
		st, err := os.Stat(filepath.Join(realDir, p))
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > bsize {
			biggest, bsize = p, st.Size()
		}
	}
	for _, tc := range []struct {
		name  string
		paths []string
	}{
		{name: "все 71 файл", paths: all},
		{name: "самый большой", paths: []string{biggest}},
		{name: "xun.pcap", paths: []string{"xun.pcap"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, _, size := realSeries(t, tc.paths...)
			ser := res.SeriesBytes()
			perGB := float64(ser) / float64(size) * (1 << 30) / (1 << 20)
			t.Logf("дамп %.1f МБ, потоков %d, ряды %.1f МБ, на 1 ГБ дампа %.1f МБ",
				float64(size)/(1<<20), len(res.Streams), float64(ser)/(1<<20), perGB)
			if perGB > 60 {
				t.Errorf("ряды %.1f МБ на 1 ГБ дампа — больше 60", perGB)
			}
		})
	}
}
