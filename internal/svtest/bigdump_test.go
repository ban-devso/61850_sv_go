package svtest_test

import (
	"bufio"
	"math/rand/v2"
	"os"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// TestWriteBigDump пишет дамп для проверки web-интерфейса на ≈100 000
// событий (web/e2e/perf.mjs): 40 потоков по 6 с, в каждом ≈2500 потерь
// одного кадра в случайных местах — каждая потеря отдельное событие
// (разрывы, разделённые нормальными кадрами, не сливаются): ≈30 000
// SMPCNT_GAP и ≈70 000 CAPTURE_LOSS там, где потери нескольких потоков
// совпали по времени, всего 100 014. Дамп ≈120 МБ,
// поэтому тест выполняется, только если задан путь:
//
//	SVTEST_BIG_DUMP=/tmp/big.pcap go test -run TestWriteBigDump ./internal/svtest
func TestWriteBigDump(t *testing.T) {
	path := os.Getenv("SVTEST_BIG_DUMP")
	if path == "" {
		t.Skip("SVTEST_BIG_DUMP не задан")
	}
	const (
		streams = 40
		frames  = 24_000 // 6 с при 4000 кадр/с
		losses  = 2_500  // на поток: в среднем через 9,6 кадра
	)
	rng := rand.New(rand.NewPCG(61850, 92)) //nolint:gosec // детерминированный генератор теста
	all := make([][]svtest.Packet, 0, streams)
	for s := range streams {
		cfg := svtest.StreamLE("BIG"+string(rune('A'+s/26))+string(rune('A'+s%26)), frames)
		cfg.Src = svtest.MAC{0x9C, 0xD3, 0x32, 0x10, 0x00, byte(s + 1)}
		cfg.PRP = nil
		cfg.Delay = time.Duration(s) * 7 * time.Microsecond
		defects := make([]svtest.Defect, 0, losses)
		// Потери не встык: между ними ≥ 2 нормальных кадра
		step := frames / losses
		for i := range losses {
			at := 100 + i*step + rng.IntN(step-3)
			if at >= frames-2 {
				break
			}
			defects = append(defects, svtest.Defect{Kind: svtest.DefectLoss, At: at, N: 1})
		}
		all = append(all, svtest.Generate(cfg, defects...))
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	if err := svtest.WritePcap(w, svtest.Mix(all...), svtest.PcapOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
