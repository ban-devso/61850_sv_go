//go:build realdumps

package web

import (
	"math"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Пара eth0/eth1 vodovod 01_48_22: секундная пауза AMU9 — кадр 50107
// eth0, dt 1000,448 мс [05, 11.3].
var realPair = []string{
	"vodovod/RAS/dumps/eth0_dump_01_48_22_01-11-2022.pcap",
	"vodovod/RAS/dumps/eth1_dump_01_48_22_01-11-2022.pcap",
}

// realPaths — абсолютные пути пары.
func realPaths(t *testing.T) []string {
	t.Helper()
	out := make([]string, len(realPair))
	for i, p := range realPair {
		abs, err := filepath.Abs(filepath.Join("../../testdata/real", p))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = abs
	}
	return out
}

// pauseTS находит событие паузы AMU9 на кадре 50107 eth0 и поток AMU9 LAN A.
func pauseTS(t *testing.T, ts *testServer, id string) (stream int, end int64) {
	t.Helper()
	var resp struct {
		Items []struct {
			Stream   int    `json:"stream"`
			EndFrame uint64 `json:"end_frame"`
			EndTS    int64  `json:"end_ts"`
			Frame    struct {
				File int `json:"file"`
			} `json:"frame"`
		} `json:"items"`
	}
	ts.getJSON("/api/analyses/"+id+"/issues?q=amu9&code=PUBLISHER_PAUSE&limit=5000", http.StatusOK, &resp)
	var sr streamsResp
	ts.getJSON("/api/analyses/"+id+"/streams", http.StatusOK, &sr)
	s9 := streamIndex(t, &sr, "AMU9", "A")
	for _, it := range resp.Items {
		if it.Stream == s9 && it.EndFrame == 50107 && it.Frame.File == 0 {
			return s9, it.EndTS
		}
	}
	t.Fatalf("нет паузы AMU9 на кадре 50107: %+v", resp.Items)
	return 0, 0
}

// checkPyramid — пауза видна в ряде dt всего потока: точка с моментом
// кадра паузы имеет max ≈ 1 000 448 мкс.
func checkPyramid(t *testing.T, ts *testServer, id string, s9 int, end int64) {
	t.Helper()
	var ser seriesResp
	ts.getJSON("/api/analyses/"+id+"/series?stream="+itoa(s9)+"&metric=dt", http.StatusOK, &ser)
	for i, x := range ser.X {
		if x <= end && end < x+ser.LevelNs {
			if ser.Max[i] == nil || *ser.Max[i] < 1_000_400 || *ser.Max[i] > 1_000_500 {
				t.Fatalf("точка паузы: %v", ser.Max[i])
			}
			t.Logf("весь поток: шаг %d мс, точек %d, max в точке паузы %.3f мкс",
				ser.LevelNs/1e6, len(ser.X), *ser.Max[i])
			return
		}
	}
	t.Fatal("нет точки с моментом паузы")
}

func TestRealLocal(t *testing.T) {
	ts := newTestServer(t)
	id := ts.local(realPaths(t)...)
	sum := ts.wait(id)
	t.Logf("local: потоков %d, событий %d, %v", sum.Report.StreamsTotal, sum.Report.EventsTotal, sum.Progress)
	s9, end := pauseTS(t, ts, id)
	checkPyramid(t, ts, id, s9, end)
	checkDetail(t, ts, id, s9, end)
}

// checkDetail — детальный ряд на паузе: кадр 50107 с dt ≈ 1 000 448 мкс.
func checkDetail(t *testing.T, ts *testServer, id string, s9 int, end int64) {
	t.Helper()
	var ser seriesResp
	ts.getJSON("/api/analyses/"+id+"/series?stream="+itoa(s9)+"&metric=dt&from="+i64(end-5e5)+
		"&to="+i64(end+5e5), http.StatusOK, &ser)
	if ser.LevelNs != 0 {
		t.Fatalf("детальный ряд: шаг %d", ser.LevelNs)
	}
	for i, f := range ser.Frame {
		if f == 50107 {
			if *ser.Min[i] < 1_000_400 || *ser.Min[i] > 1_000_500 {
				t.Fatalf("кадр 50107: dt %v", *ser.Min[i])
			}
			t.Logf("детальный ряд: кадр 50107 dt %.3f мкс", *ser.Min[i])
			return
		}
	}
	t.Fatalf("в детальном ряде нет кадра 50107: %v", ser.Frame)
}

func TestRealUpload(t *testing.T) {
	ts := newTestServer(t)
	paths := realPaths(t)
	files := make([]namedFile, len(paths))
	for i, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		files[i] = namedFile{name: filepath.Base(p), data: b}
	}
	id := ts.upload("?count=2", files...)
	sum := ts.wait(id)
	t.Logf("upload: потоков %d, событий %d, %v", sum.Report.StreamsTotal, sum.Report.EventsTotal, sum.Progress)
	if !sum.Detail {
		t.Fatal("загрузка без временной копии")
	}
	s9, end := pauseTS(t, ts, id)
	checkPyramid(t, ts, id, s9, end)
	// Временная копия: детальный ряд и осциллограмма — как у файла с диска.
	checkDetail(t, ts, id, s9, end)
	checkRealWave(t, ts, id, s9, end)
}

// checkRealWave — осциллограмма AMU9 через секундную паузу (разрыв —
// точка null) и сравнение копий LAN A и B потока AMU9.
func checkRealWave(t *testing.T, ts *testServer, id string, s9 int, end int64) {
	t.Helper()
	base := "/api/analyses/" + id
	var w waveResp
	ts.getJSON(base+"/waveform?stream="+itoa(s9)+"&from="+i64(end-1_010_000_000)+"&to="+i64(end+5e6), http.StatusOK, &w)
	gap := -1
	for i := range w.X {
		if w.SmpCnt[i] == nil {
			gap = i
		}
	}
	if !w.Scaled || w.BucketNs != 0 || gap < 0 || w.Min[4][gap] != nil {
		t.Fatalf("осциллограмма через паузу: масштаб %v, корзина %d, разрыв %d", w.Scaled, w.BucketNs, gap)
	}
	t.Logf("осциллограмма AMU9: %d отсчётов, разрыв после smpCnt %d, Ua до паузы %.2f В",
		w.Samples, *w.SmpCnt[gap-1], *w.Min[4][gap-1])
	var sr streamsResp
	ts.getJSON(base+"/streams", http.StatusOK, &sr)
	b9 := streamIndex(t, &sr, "AMU9", "B")
	var cmp struct {
		Pairs    int     `json:"pairs"`
		OnlyA    int     `json:"only_a"`
		OnlyB    int     `json:"only_b"`
		Unpaired float64 `json:"unpaired"`
		DelayUs  struct {
			Mean, Std, Min, Max float64
		} `json:"delay_us"`
		Diff []struct {
			MaxAbs float64 `json:"max_abs"`
		} `json:"diff"`
	}
	ts.getJSON(base+"/compare?a="+itoa(s9)+"&b="+itoa(b9)+"&from="+i64(end+1e8)+"&to="+i64(end+11e8),
		http.StatusOK, &cmp)
	t.Logf("AMU9 A/B: пар %d, без пары %d/%d, задержка B %.1f ± %.1f мкс [%.1f; %.1f]",
		cmp.Pairs, cmp.OnlyA, cmp.OnlyB, cmp.DelayUs.Mean, cmp.DelayUs.Std, cmp.DelayUs.Min, cmp.DelayUs.Max)
	if cmp.Pairs < 3000 || cmp.Diff[4].MaxAbs != 0 || math.Abs(cmp.DelayUs.Mean) > 200 {
		t.Fatalf("сравнение LAN A и B: %+v", cmp)
	}
}
