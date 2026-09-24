package analysis

import (
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Чистые синтетические захваты: каркас не выдаёт событий, все кадры
// попадают в потоки.

func TestCleanNoEvents(t *testing.T) {
	prp := svtest.Generate(svtest.StreamLE("AMU1", 6000))
	eth0, eth1, prp0 := svtest.SplitPRP(prp)

	le4800 := rateStream(4800, 2, 4000, 6000)
	le4800.Jitter = 50 * time.Microsecond
	le4800.Seed = 7
	le12800 := rateStream(12800, 8, 100, 3000)
	le12800.SvID, le12800.Src = "MU8", macB

	multi := make([][]svtest.Packet, 0, 10)
	for i := range 10 {
		c := leStream("AMU"+string(rune('0'+i)), svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, byte(i)}, 5000)
		c.StartSmpCnt = 397 * i
		c.Delay = 880 * time.Microsecond
		multi = append(multi, svtest.Generate(c))
	}

	// frames — кадров в потоках по файлам; comb — в объединённом потоке
	// A+B (без первого отсчёта: он пришёл до появления второй LAN).
	tests := []struct {
		name   string
		files  [][]svtest.Packet
		frames int
		comb   int
	}{
		{"eth0, eth1, prp0 одного захвата", [][]svtest.Packet{eth0, eth1, prp0}, 18000, 5999},
		{"LAN A и B в одном файле", [][]svtest.Packet{prp}, 12000, 5999},
		{"4800/2 с джиттером", [][]svtest.Packet{svtest.Generate(le4800)}, 6000, 0},
		{"12800/8", [][]svtest.Packet{svtest.Generate(le12800)}, 3000, 0},
		{"10 потоков в файле", [][]svtest.Packet{svtest.Mix(multi...)}, 50000, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.files...)
			wantCodes(t, res)
			var frames, comb uint64
			for i := range res.Streams {
				m := &res.Streams[i]
				if m.Source.File == CombinedFile {
					comb += m.Frames
				} else {
					frames += m.Frames
				}
				if m.RateBy != RateWrap || m.RateMismatch {
					t.Errorf("%s %+v: частота %d (%d), расхождение %v", m.Key.SvID, m.Source, m.Rate, m.RateBy, m.RateMismatch)
				}
			}
			if frames != uint64(tt.frames) {
				t.Errorf("кадров в потоках %d, ожидается %d", frames, tt.frames)
			}
			if comb != uint64(tt.comb) {
				t.Errorf("кадров в объединённом потоке %d, ожидается %d", comb, tt.comb)
			}
			if res.Overflow || len(res.Events) != 0 {
				t.Errorf("событий %d, переполнение %v", len(res.Events), res.Overflow)
			}
		})
	}
}

func TestFinishTwice(t *testing.T) {
	e := newTestEngine(DefaultConfig(), defaultNames(1))
	feedFiles(t, e, svtest.Generate(leStream("AMU1", macA, 10)))
	if a, b := e.Finish(), e.Finish(); a != b {
		t.Error("повторный Finish вернул другой результат")
	}
}
