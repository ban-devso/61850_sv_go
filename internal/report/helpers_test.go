package report

import (
	"bytes"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Обвязка тестов: синтетика svtest пишется в pcap в памяти и прогоняется
// через analysis.Run, как в CLI.

// msk — пояс Europe/Moscow (UTC+3 без перехода на летнее время).
func msk(t testing.TB) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Moscow")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// analyze прогоняет файлы (срез кадров на файл) с именами names.
func analyze(t testing.TB, names []string, files ...[]svtest.Packet) *analysis.Result {
	t.Helper()
	srcs := make([]capture.Source, len(files))
	infos := make([]analysis.FileInfo, len(files))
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
		infos[i] = analysis.FileInfo{Name: names[i]}
	}
	res, err := analysis.Run(t.Context(), analysis.DefaultConfig(), infos, capture.NewMerger(srcs...))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// pauseStream — поток 4000/1 по LAN A и B, 3 с, со smpCnt с 3900
// и секундной паузой публикации с кадра 5000 [05, 11.3].
func pauseStream(svID string, mac byte) []svtest.Packet {
	c := svtest.StreamLE(svID, 12000)
	c.Src = svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, mac}
	c.StartSmpCnt = 3900
	return svtest.Generate(c, svtest.Defect{Kind: svtest.DefectPause, At: 5000, Dur: time.Second})
}

// pairResult — eth0 (LAN A) и eth1 (LAN B): AMU9 с паузой и AMU1 без.
func pairResult(t testing.TB) *analysis.Result {
	t.Helper()
	c := svtest.StreamLE("AMU1", 12000)
	c.Src = svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, 1}
	c.StartSmpCnt = 3900
	pkts := svtest.Mix(pauseStream("AMU9", 9), svtest.Generate(c))
	a, b, _ := svtest.SplitPRP(pkts)
	return analyze(t, []string{"eth0.pcap", "eth1.pcap"}, a, b)
}

// testVendor — производитель по MAC для тестов.
func testVendor(mac [6]byte) string {
	if mac[0] == 0x9C && mac[1] == 0xD3 && mac[2] == 0x32 {
		return "PLC Technology Ltd"
	}
	return ""
}

// findStream возвращает поток svID источника lan.
func findStream(t testing.TB, r *Report, svID, lan string) *Stream {
	t.Helper()
	for i := range r.Streams {
		if s := &r.Streams[i]; s.ID.SvID == svID && s.Source.LAN == lan {
			return s
		}
	}
	t.Fatalf("нет потока %s LAN %s", svID, lan)
	return nil
}
