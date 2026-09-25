package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Временная копия загрузки: создание, удаление при DELETE, Close, ошибке
// загрузки и после аварийного завершения прошлого процесса.

// waveFiles — пара eth0/eth1 с трёхфазной системой 50 Гц (100 В, 5 А):
// MU1 и MU2 (smpCnt MU2 на 2 больше — φ меньше на 500 мкс), 2 с.
func waveFiles(t *testing.T) (eth0, eth1 []byte) {
	t.Helper()
	sig := svtest.ThreePhase{I: 5, U: 100, IAngle: -30}.Signal()
	c1 := svtest.StreamLE("MU1", 8000)
	c1.Src, c1.Signal = macA, sig
	c2 := svtest.StreamLE("MU2", 8000)
	c2.Src, c2.Signal = mac9, sig
	pkts := svtest.Mix(svtest.Generate(c1), svtest.Generate(c2, svtest.Defect{Kind: svtest.DefectSmpCntBack, N: -2}))
	a, b, _ := svtest.SplitPRP(pkts)
	return pcapBytes(t, a), pcapBytes(t, b)
}

// tempDirs — каталоги временных копий в tmp.
func tempDirs(t *testing.T, tmp string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(tmp, "svanalyzer-"+strconv.Itoa(os.Getpid())+"-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// waitNoTemp ждёт удаления каталогов временных копий.
func waitNoTemp(t *testing.T, tmp string) {
	t.Helper()
	for range 100 {
		if len(tempDirs(t, tmp)) == 0 {
			return
		}
		<-time.After(20 * time.Millisecond)
	}
	t.Fatalf("временная копия не удалена: %v", tempDirs(t, tmp))
}

// TestTempCopyClose — копия удаляется при DELETE и остановке сервера;
// неудачная загрузка копию не оставляет.
func TestTempCopyClose(t *testing.T) {
	tmp := t.TempDir()
	ts := newTestServer(t, func(c *Config) { c.TempDir = tmp })
	eth0, _ := waveFiles(t)
	id := ts.upload("", namedFile{"eth0.pcap", eth0})
	if sum := ts.wait(id); !sum.Detail {
		t.Fatalf("сводка %+v", sum)
	}
	if len(tempDirs(t, tmp)) != 1 {
		t.Fatal("нет временной копии")
	}
	// Файлов меньше count — failed, копия удаляется сразу.
	bad := ts.upload("?count=2", namedFile{"eth0.pcap", eth0})
	if sum := ts.wait2(bad); sum.State != stateFailed || sum.Detail {
		t.Fatalf("неудачная загрузка %+v", sum)
	}
	if len(tempDirs(t, tmp)) != 1 {
		t.Fatalf("копии после неудачной загрузки: %v", tempDirs(t, tmp))
	}
	// DELETE удаляет копию своего анализа.
	del := ts.upload("", namedFile{"eth0.pcap", eth0})
	ts.wait(del)
	before := tempDirs(t, tmp)
	if code, _ := ts.do(http.MethodDelete, "/api/analyses/"+del, nil); code != http.StatusNoContent || len(before) != 2 {
		t.Fatalf("DELETE: %d, копий %d", code, len(before))
	}
	for range 100 {
		if len(tempDirs(t, tmp)) == 1 {
			break
		}
		<-time.After(20 * time.Millisecond)
	}
	if left := tempDirs(t, tmp); len(left) != 1 {
		t.Fatalf("после DELETE: %v", left)
	}
	ts.s.Close()
	waitNoTemp(t, tmp)
}

// wait2 ждёт завершения анализа (в том числе с ошибкой) опросом сводки.
func (ts *testServer) wait2(id string) summaryJSON {
	ts.t.Helper()
	var sum summaryJSON
	for range 500 {
		ts.getJSON("/api/analyses/"+id, http.StatusOK, &sum)
		if sum.State != stateRunning {
			return sum
		}
		<-time.After(10 * time.Millisecond)
	}
	ts.t.Fatal("анализ не завершился")
	return sum
}

// TestSweepTemps — при запуске удаляются копии завершившихся процессов.
func TestSweepTemps(t *testing.T) {
	tmp := t.TempDir()
	dead := filepath.Join(tmp, "svanalyzer-999999999-1")
	own := filepath.Join(tmp, "svanalyzer-"+strconv.Itoa(os.Getpid())+"-2")
	other := filepath.Join(tmp, "svanalyzer-foo")
	for _, d := range []string{dead, own, other} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	newTestServer(t, func(c *Config) { c.TempDir = tmp })
	for d, want := range map[string]bool{dead: false, own: true, other: true} {
		if _, err := os.Stat(d); (err == nil) != want {
			t.Errorf("%s: есть %v, ожидалось %v", d, err == nil, want)
		}
	}
}
