package report

import (
	"bytes"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// csvResult — результат с событиями, у которых в svID разделитель,
// кавычки и перевод строки.
func csvResult() *analysis.Result {
	ts := time.Date(2022, 10, 31, 22, 48, 24, 363000, time.UTC).UnixNano()
	key := analysis.StreamKey{SvID: "AMU;9 \"x\"\ny", Src: [6]byte{0x9C, 0xD3, 0x32, 0, 0, 9}}
	a := analysis.Source{File: 0, LAN: analysis.LANA}
	res := &analysis.Result{
		Files:   []analysis.FileInfo{{Name: "eth0.pcap"}, {Name: "eth1.pcap"}},
		Streams: []analysis.StreamMetrics{{Key: key, Source: a}},
		Events: []analysis.Event{
			{
				Stream: key, Source: a, FrameFile: 0, FrameLAN: analysis.LANA,
				Code: analysis.CodePublisherPause, Severity: analysis.Error,
				StartFrame: 50106, EndFrame: 50107, StartTS: ts - 1000448000, EndTS: ts, Count: 1,
				Before: 3996, After: 0, Dt: 1000448000, LostByTime: 4000, SeqGap: 1,
				Flags: analysis.FlagStartArtifact,
			},
			{
				Stream: key, Source: analysis.Source{File: analysis.CombinedFile, LAN: analysis.LANAB},
				FrameFile: 1, FrameLAN: analysis.LANB,
				Code: analysis.CodePRPLanMissing, Severity: analysis.Error,
				StartFrame: 9, EndFrame: 12, StartTS: ts, EndTS: ts + 1000, Count: 2, Before: 17, After: 18,
			},
			{
				Source: analysis.Source{File: 1}, FrameFile: 1, Code: analysis.CodeCaptureTimeBack,
				Severity: analysis.Warning, StartFrame: 7, EndFrame: 7, StartTS: ts, EndTS: ts, Count: 1, Dt: -1500000,
			},
		},
	}
	res.Counts[analysis.CodePublisherPause] = 1
	res.Counts[analysis.CodePRPLanMissing] = 2
	res.Counts[analysis.CodeCaptureTimeBack] = 1
	return res
}

func readCSV(t *testing.T, data []byte, comma rune) [][]string {
	t.Helper()
	if !bytes.HasPrefix(data, []byte("\xEF\xBB\xBF")) {
		t.Fatalf("нет BOM UTF-8: % x", data[:min(len(data), 8)])
	}
	cr := csv.NewReader(bytes.NewReader(data[3:]))
	cr.Comma = comma
	recs, err := cr.ReadAll()
	if err != nil {
		t.Fatalf("CSV: %v\n%s", err, data)
	}
	return recs
}

func TestWriteEventsCSV(t *testing.T) {
	tests := []struct {
		name  string
		comma rune
		read  rune
		loc   *time.Location
		start string
		zone  string
	}{
		{"по умолчанию «;», МСК", 0, ';', msk(t), "2022-11-01 01:48:22.999915 MSK", "MSK"},
		{"запятая, UTC", ',', ',', time.UTC, "2022-10-31 22:48:22.999915 UTC", "UTC"},
		{"табуляция", '\t', '\t', time.UTC, "2022-10-31 22:48:22.999915 UTC", "UTC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Build(csvResult(), Options{Location: tt.loc, CSVComma: tt.comma})
			var buf bytes.Buffer
			if err := r.WriteEventsCSV(&buf); err != nil {
				t.Fatal(err)
			}
			data := buf.Bytes()
			recs := readCSV(t, data, tt.read)
			if len(recs) != 4 {
				t.Fatalf("строк %d:\n%s", len(recs), data)
			}
			head := recs[0]
			if len(head) != 15 || head[0] != "№" || head[7] != "Начало ("+tt.zone+")" || head[12] != "Текст" {
				t.Errorf("шапка %q", head)
			}
			want := []string{
				"1", "PUBLISHER_PAUSE", "ошибка", "AMU;9 \"x\"\ny", "9c:d3:32:00:00:09", "eth0.pcap", "A",
				tt.start, recs[1][8], "50106", "50107", "1",
				"пауза публикации 1000,4 мс: smpCnt 3996 → 0, разрыв PRP SeqNr 1, потеряно ≈ 4000 отсчётов " +
					"(артефакт старта захвата)",
				"smpCnt до=3996; smpCnt после=0; dt=1000,4 мс; потеряно по smpCnt=0; потеряно по времени=4000; " +
					"разрыв SeqNr=1",
				"артефакт старта захвата",
			}
			if strings.Join(recs[1], "|") != strings.Join(want, "|") {
				t.Errorf("строка\n%q\nожидается\n%q", recs[1], want)
			}
			if m := recs[2]; m[5] != "eth1.pcap" || m[6] != "A+B (кадр из B)" || m[11] != "2" ||
				!strings.HasSuffix(m[12], " "+tt.zone) || m[13] != "smpCnt с=17; smpCnt по=18; есть в LAN=B" {
				t.Errorf("объединённый поток %q", m)
			}
			if f := recs[3]; f[3] != "" || f[4] != "" || f[2] != "предупреждение" || f[6] != "none" || f[14] != "" {
				t.Errorf("событие файла %q", f)
			}
			// Поле с разделителем, кавычками и переводом строки — в кавычках,
			// кавычки удвоены; строки и переводы внутри полей — CRLF.
			if !bytes.Contains(data, []byte(`"AMU;9 ""x""`+"\r\ny\"")) || !bytes.Contains(data, []byte("\r\n2")) {
				t.Errorf("экранирование:\n%s", data)
			}
		})
	}
}

func TestWriteEventsCSVEmpty(t *testing.T) {
	r := Build(&analysis.Result{}, Options{Location: time.UTC})
	var buf bytes.Buffer
	if err := r.WriteEventsCSV(&buf); err != nil {
		t.Fatal(err)
	}
	if recs := readCSV(t, buf.Bytes(), ';'); len(recs) != 1 {
		t.Errorf("строк %d", len(recs))
	}
}

func TestWriteEventsCSVError(t *testing.T) {
	r := Build(pairResult(t), Options{Location: time.UTC})
	if err := r.WriteEventsCSV(&errWriter{n: 10}); !errors.Is(err, errWrite) {
		t.Errorf("ошибка %v", err)
	}
}
