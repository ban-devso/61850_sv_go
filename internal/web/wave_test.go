package web

import (
	"bytes"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/pcapgo"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Этап 6: эндпоинты по отсчётам на временной копии загрузки и файлах с диска.

// sampleTS — момент отсчёта k MU1 (4000 Гц, без задержки).
func sampleTS(k int) int64 { return svtest.Epoch + int64(k)*250_000 }

// waveResp — ответ waveform (и общие поля rms, compare).
type waveResp struct {
	Stream     int    `json:"stream"`
	DataStream int    `json:"data_stream"`
	Rate       int    `json:"rate"`
	Scaled     bool   `json:"scaled"`
	ScaleNote  string `json:"scale_note"`
	Channels   []struct {
		Index int    `json:"index"`
		Name  string `json:"name"`
		Unit  string `json:"unit"`
		Phase string `json:"phase"`
	} `json:"channels"`
	Samples  int          `json:"samples"`
	BucketNs int64        `json:"bucket_ns"`
	X        []int64      `json:"x"`
	Min      [][]*float64 `json:"min"`
	Max      [][]*float64 `json:"max"`
	Quality  []*int       `json:"quality"`
	SmpCnt   []*int       `json:"smp_cnt"`
	Frame    []*uint64    `json:"frame"`
}

func TestTempCopyUpload(t *testing.T) {
	tmp := t.TempDir()
	ts := newTestServer(t, func(c *Config) { c.TempDir = tmp })
	eth0, eth1 := waveFiles(t)
	id := ts.upload("?count=2", namedFile{"eth0.pcap", eth0}, namedFile{"eth1.pcap", eth1})
	sum := ts.wait(id)
	if !sum.Detail || sum.Source != sourceUpload {
		t.Fatalf("сводка %+v", sum)
	}
	dirs := tempDirs(t, tmp)
	if len(dirs) != 1 {
		t.Fatalf("каталоги копии %v", dirs)
	}
	for i, want := range [][]byte{eth0, eth1} {
		name := []string{"0_eth0.pcap", "1_eth1.pcap"}[i]
		got, err := os.ReadFile(filepath.Join(dirs[0], name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("копия %s: %d байт, ожидалось %d: %v", name, len(got), len(want), err)
		}
	}
	var sr streamsResp
	ts.getJSON("/api/analyses/"+id+"/streams", http.StatusOK, &sr)
	s1, s2 := streamIndex(t, &sr, "MU1", "A"), streamIndex(t, &sr, "MU2", "A")
	base := "/api/analyses/" + id

	// Детальный ряд — как у файла с диска.
	var ser seriesResp
	ts.getJSON(base+"/series?stream="+itoa(s1)+"&metric=dt&from="+i64(sampleTS(4000))+"&to="+i64(sampleTS(4010)),
		http.StatusOK, &ser)
	if ser.LevelNs != 0 || len(ser.X) != 11 {
		t.Fatalf("детальный ряд загрузки: уровень %d, точек %d", ser.LevelNs, len(ser.X))
	}

	var w waveResp
	ts.getJSON(base+"/waveform?stream="+itoa(s1)+"&from="+i64(sampleTS(4000))+"&to="+i64(sampleTS(4079)),
		http.StatusOK, &w)
	if !w.Scaled || w.ScaleNote == "" || w.Samples != 80 || w.BucketNs != 0 || len(w.X) != 80 ||
		len(w.SmpCnt) != 80 || len(w.Frame) != 80 || w.Channels[4].Name != "Ua" || w.Channels[4].Unit != "V" ||
		w.Channels[4].Phase != "A" {
		t.Fatalf("осциллограмма %+v", w)
	}
	if v := *w.Max[4][0]; math.Abs(v-100*math.Sqrt2) > 0.01 || *w.SmpCnt[0] != 0 || *w.Quality[0] != 0 {
		t.Fatalf("Ua в smpCnt = 0: %v", v)
	}
	w = waveResp{}
	ts.getJSON(base+"/waveform?stream="+itoa(s1)+"&from="+i64(sampleTS(4000))+"&to="+i64(sampleTS(8000)-1)+"&px=100",
		http.StatusOK, &w)
	if w.BucketNs != 10_000_000 || len(w.X) != 100 || w.SmpCnt != nil || w.Frame != nil {
		t.Fatalf("прореживание: корзина %d, точек %d", w.BucketNs, len(w.X))
	}

	var rms struct {
		Grid   int          `json:"grid"`
		Window int          `json:"window"`
		Min    [][]*float64 `json:"min"`
		Mean   []*float64   `json:"mean"`
		Freq   struct {
			Ref  int       `json:"ref"`
			Hz   []float64 `json:"hz"`
			Mean *float64  `json:"mean"`
		} `json:"freq"`
	}
	ts.getJSON(base+"/rms?stream="+itoa(s1)+"&from="+i64(sampleTS(4000))+"&to="+i64(sampleTS(4399)), http.StatusOK, &rms)
	if rms.Grid != 50 || rms.Window != 80 || rms.Min[4][0] != nil || math.Abs(*rms.Min[4][79]-100) > 0.01 ||
		math.Abs(*rms.Mean[0]-5) > 0.01 || rms.Freq.Ref != 4 || math.Abs(*rms.Freq.Mean-50) > 0.001 {
		t.Fatalf("RMS %+v", rms)
	}

	var ph struct {
		Basis   string                        `json:"basis"`
		Ref     struct{ Stream, Channel int } `json:"ref"`
		Streams []struct {
			SvID    string     `json:"sv_id"`
			Synced  bool       `json:"synced"`
			PhaseUs float64    `json:"phase_us"`
			Mag     []*float64 `json:"mag"`
			Angle   []*float64 `json:"angle"`
			Error   string     `json:"error"`
		} `json:"streams"`
		Warnings []string `json:"warnings"`
	}
	for _, tt := range []struct {
		basis string
		want  float64
	}{{"", -9}, {"frame", 0}} {
		ts.getJSON(base+"/phasors?stream="+itoa(s1)+","+itoa(s2)+"&at="+i64(sampleTS(5000))+"&basis="+tt.basis,
			http.StatusOK, &ph)
		b := ph.Streams[1]
		if ph.Ref.Stream != s1 || ph.Ref.Channel != 4 || b.Error != "" || !b.Synced ||
			math.Abs(*b.Angle[4]-tt.want) > 0.05 || math.Abs(*b.Mag[4]-100) > 0.01 ||
			math.Abs(ph.Streams[0].PhaseUs-b.PhaseUs-500) > 1 {
			t.Fatalf("векторы %q: %+v", tt.basis, ph)
		}
	}

	var cmp struct {
		Pairs   int `json:"pairs"`
		DelayUs struct {
			Mean float64 `json:"mean"`
		} `json:"delay_us"`
		Diff []struct {
			RMS float64 `json:"rms"`
		} `json:"diff"`
		X        []int64  `json:"x"`
		Warnings []string `json:"warnings"`
	}
	ts.getJSON(base+"/compare?a="+itoa(s1)+"&b="+itoa(streamIndex(t, &sr, "MU1", "B"))+
		"&from="+i64(sampleTS(4000))+"&to="+i64(sampleTS(4999)), http.StatusOK, &cmp)
	if cmp.Pairs != 1000 || cmp.DelayUs.Mean != 0 || cmp.Diff[4].RMS != 0 || len(cmp.Warnings) != 0 {
		t.Fatalf("сравнение LAN A и B: %+v", cmp)
	}

	checkPcap(t, ts, base, s1)

	if code, _ := ts.do(http.MethodDelete, base, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", code)
	}
	waitNoTemp(t, tmp)
}

// checkPcap — фрагмент потока: имя файла, читается capture и pcapgo.
func checkPcap(t *testing.T, ts *testServer, base string, s1 int) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		ts.url+base+"/pcap?stream="+itoa(s1)+"&from="+i64(sampleTS(4000))+"&to="+i64(sampleTS(4999)), nil)
	resp, err := ts.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pcap: %d %s %v", resp.StatusCode, body, err)
	}
	_, prm, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	if err != nil || prm["filename"] != "eth0_000001.000_250ms_MU1.pcap" ||
		resp.Header.Get("Content-Type") != "application/vnd.tcpdump.pcap" {
		t.Fatalf("заголовки %v: %v", resp.Header, err)
	}
	r, err := capture.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	var f capture.Frame
	for {
		err := r.Next(&f)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	pr, err := pcapgo.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	pg := 0
	for {
		if _, _, err := pr.ReadPacketData(); err != nil {
			break
		}
		pg++
	}
	if n != 1000 || pg != 1000 {
		t.Fatalf("кадров %d / pcapgo %d", n, pg)
	}
}

// TestTempCopyDisabled — без копии эндпоинты по отсчётам отвечают 409.
func TestTempCopyDisabled(t *testing.T) {
	tmp := t.TempDir()
	ts := newTestServer(t, func(c *Config) { c.TempDir, c.NoTempCopy = tmp, true })
	eth0, _ := waveFiles(t)
	id := ts.upload("", namedFile{"eth0.pcap", eth0})
	if sum := ts.wait(id); sum.Detail {
		t.Fatalf("сводка %+v", sum)
	}
	base := "/api/analyses/" + id
	q := "?stream=0&a=0&b=1&at=" + i64(sampleTS(4000)) + "&from=" + i64(sampleTS(4000)) + "&to=" + i64(sampleTS(4100))
	for _, ep := range []string{"waveform", "rms", "phasors", "compare", "pcap"} {
		code, b := ts.do(http.MethodGet, base+"/"+ep+q, nil)
		if code != http.StatusConflict || !strings.Contains(string(b), "временной копии") {
			t.Errorf("%s: %d %s", ep, code, b)
		}
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("файлы в каталоге копий: %v", left)
	}
}

// TestWaveErrors — ошибки параметров эндпоинтов по отсчётам (анализ local).
func TestWaveErrors(t *testing.T) {
	ts := newTestServer(t)
	eth0, _ := waveFiles(t)
	path := filepath.Join(t.TempDir(), "eth0.pcap")
	if err := os.WriteFile(path, eth0, 0o600); err != nil {
		t.Fatal(err)
	}
	id := ts.local(path)
	if sum := ts.wait(id); !sum.Detail {
		t.Fatalf("сводка %+v", sum)
	}
	base := "/api/analyses/" + id
	from := i64(sampleTS(4000))
	for _, tt := range []struct {
		path string
		code int
		msg  string
	}{
		{"/waveform?stream=0&from=" + from + "&to=" + i64(sampleTS(4000)+3e9), 400, "не больше 2s"},
		{"/waveform?from=" + from + "&to=" + from, 400, "stream: обязательный"},
		{"/waveform?stream=0&from=" + from, 400, "to: обязательный"},
		{"/waveform?stream=9&from=" + from + "&to=" + from, 400, "нет такого потока"},
		{"/waveform?stream=0&from=" + from + "&to=" + from + "&raw=2", 400, "raw"},
		{"/rms?stream=0&from=" + from + "&to=" + from + "&grid=55", 400, "50 или 60"},
		{"/phasors?stream=0&at=" + from + "&basis=x", 400, "basis"},
		{"/phasors?stream=0&at=" + from + "&ref=a:b", 400, "ref"},
		{"/phasors?stream=0&at=" + from + "&periods=51", 400, "periods"},
		{"/phasors?at=" + from, 400, "stream"},
		{"/compare?a=0&b=0&from=" + from + "&to=" + from, 400, "сам с собой"},
		{"/pcap?from=" + from + "&to=" + i64(sampleTS(4000)+61e9), 400, "не больше 1m0s"},
		{"/waveform?stream=0&from=" + from + "&to=" + from, 200, ""},
		{"/pcap?from=" + from + "&to=" + from, 200, ""},
	} {
		code, b := ts.do(http.MethodGet, base+tt.path, nil)
		if code != tt.code || !strings.Contains(string(b), tt.msg) {
			t.Errorf("%s: %d %s", tt.path, code, b)
		}
	}
	if code, _ := ts.do(http.MethodGet, "/api/analyses/нет/waveform", nil); code != http.StatusNotFound {
		t.Errorf("нет анализа: %d", code)
	}
}

// TestFragmentName — имя файла фрагмента.
func TestFragmentName(t *testing.T) {
	msk := time.FixedZone("MSK", 3*3600)
	got := fragmentName([]string{"eth0_dump_23_36_29.pcap"}, svtest.Epoch+1_234_567_890, svtest.Epoch+3_234_567_890,
		"AMU 6/?", msk)
	if want := "eth0_dump_23_36_29_030001.234_2000ms_AMU_6__.pcap"; got != want {
		t.Fatalf("%s, ожидается %s", got, want)
	}
}
