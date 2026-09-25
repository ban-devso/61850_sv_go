//go:build realdumps

package analysis

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// Приёмка группы «датасет, quality и HSR» на реальных дампах: эталон —
// tools/pyref/svquality.py (testdata/golden/real/accept/svquality.jsonl).
// На дампах quality = 0 во всех каналах, датасет потока не меняется, HSR
// нет [05, 11.1]; сверка идёт с пересчитанным эталоном, а не с документом.

// qualityRefStream — поток эталона svquality.py.
type qualityRefStream struct {
	SvID          string                       `json:"svid"`
	Src           string                       `json:"src"`
	LAN           string                       `json:"lan"`
	ASDUs         uint64                       `json:"asdus"`
	SeqLens       map[string]uint64            `json:"seq_lens"`
	SizeChanges   uint64                       `json:"size_changes"`
	Attrs         map[string]uint64            `json:"attrs"`
	Channels      map[string]map[string]uint64 `json:"channels"`
	QualityEvents map[string]uint64            `json:"quality_events"`
	HSRFrames     uint64                       `json:"hsr_frames"`
	HSRBad        uint64                       `json:"hsr_bad"`
}

// loadQualityRef читает эталон: файл → потоки.
func loadQualityRef(t *testing.T) map[string][]qualityRefStream {
	t.Helper()
	f, err := os.Open(filepath.Join(acceptDir, "svquality.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := make(map[string][]qualityRefStream)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var line struct {
			File    string             `json:"file"`
			Streams []qualityRefStream `json:"streams"`
		}
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		out[line.File] = line.Streams
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// qualityCountsOf — счётчики по именам признаков.
func qualityCountsOf(c *QualityCounts) map[string]uint64 {
	m := map[string]uint64{}
	for a, n := range c {
		if n != 0 {
			m[QualityAttr(a).String()] = n
		}
	}
	return m
}

func equalCounts(a, b map[string]uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestRealDumpsDataset(t *testing.T) {
	ref := loadQualityRef(t)
	files := realFiles(t)
	var streams, asdus, nonzero, sizeCh, hsr, events uint64
	for _, f := range files {
		refs, ok := ref[f]
		if !ok {
			t.Errorf("%s: нет в эталоне", f)
			continue
		}
		res := runReal(t, DefaultConfig(), f)
		// События группы по потокам (с повторами).
		type evKey struct {
			svID, src, lan string
			code           Code
		}
		evs := map[evKey]uint64{}
		for i := range res.Events {
			e := &res.Events[i]
			switch e.Code {
			case CodeQuality, CodeDatasetSizeChange, CodeHSRLSDUBad:
				k := evKey{e.Stream.SvID, macString(e.Stream.Src), e.Source.LAN.String(), e.Code}
				evs[k] += uint64(e.Count)
				events += uint64(e.Count)
			}
		}
		seen := 0
		for i := range res.Streams {
			m := &res.Streams[i]
			if m.Source.File == CombinedFile {
				continue
			}
			var r *qualityRefStream
			for j := range refs {
				if refs[j].SvID == m.Key.SvID && refs[j].Src == macString(m.Key.Src) && refs[j].LAN == m.Source.LAN.String() {
					r = &refs[j]
				}
			}
			name := fmt.Sprintf("%s %s %s", f, m.Key.SvID, m.Source.LAN)
			if r == nil {
				t.Errorf("%s: нет в эталоне", name)
				continue
			}
			seen++
			d := &m.Dataset
			q := &d.Quality
			if q.ASDUs != r.ASDUs || q.ASDUs != m.ASDUs {
				t.Errorf("%s: ASDU с quality %d, в потоке %d, эталон %d", name, q.ASDUs, m.ASDUs, r.ASDUs)
			}
			if got := qualityCountsOf(&q.Attrs); !equalCounts(got, r.Attrs) {
				t.Errorf("%s: признаки %v, эталон %v", name, got, r.Attrs)
			}
			if len(q.Channels) != len(r.Channels) {
				t.Errorf("%s: каналов с признаками %d, эталон %d", name, len(q.Channels), len(r.Channels))
			}
			for _, c := range q.Channels {
				if got := qualityCountsOf(&c.ASDUs); !equalCounts(got, r.Channels[strconv.Itoa(c.Channel)]) {
					t.Errorf("%s канал %d: %v, эталон %v", name, c.Channel, got, r.Channels[strconv.Itoa(c.Channel)])
				}
			}
			var qev uint64
			for _, n := range r.QualityEvents {
				qev += n
			}
			k := evKey{m.Key.SvID, macString(m.Key.Src), m.Source.LAN.String(), 0}
			for _, c := range []struct {
				code      Code
				got, want uint64
			}{
				{CodeQuality, q.Changes, qev},
				{CodeDatasetSizeChange, d.SizeChanges, r.SizeChanges},
				{CodeHSRLSDUBad, d.HSR.LSDUBad, r.HSRBad},
			} {
				k.code = c.code
				if c.got != c.want || evs[k] != c.want {
					t.Errorf("%s: %s метрика %d, событий %d, эталон %d", name, c.code, c.got, evs[k], c.want)
				}
			}
			if d.HSR.Frames != r.HSRFrames {
				t.Errorf("%s: кадров HSR %d, эталон %d", name, d.HSR.Frames, r.HSRFrames)
			}
			streams++
			asdus += q.ASDUs
			nonzero += q.Attrs[QualityInvalid] + q.Attrs[QualityQuestionable] + q.Attrs[QualityReserved]
			sizeCh += d.SizeChanges
			hsr += d.HSR.Frames
		}
		if seen != len(refs) {
			t.Errorf("%s: потоков %d, эталон %d", f, seen, len(refs))
		}
	}
	t.Logf("потоков %d, ASDU %d: с invalid/questionable %d, смен размера seqData %d, кадров HSR %d, событий группы %d",
		streams, asdus, nonzero, sizeCh, hsr, events)
}

// macString — MAC как в эталонах: «9c:d3:32:00:a6:b8».
func macString(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}
