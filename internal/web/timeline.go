package web

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// Карта событий [06, timeline]: число событий по корзинам времени на поток
// и серьёзность и список длинных событий — без выдачи самих событий.

// timelineRow — строка карты: поток и счётчики по корзинам.
type timelineRow struct {
	Stream int     `json:"stream"`
	E      []int32 `json:"E,omitempty"`
	W      []int32 `json:"W,omitempty"`
	I      []int32 `json:"I,omitempty"`
}

// timelineLong — событие длиннее корзины (слитые перекрытия одного потока
// и кода: count > 1).
type timelineLong struct {
	Stream   int    `json:"stream"`
	Index    int    `json:"index"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	StartTS  int64  `json:"start_ts"`
	EndTS    int64  `json:"end_ts"`
	Count    int    `json:"count"`
}

// timelineJSON — ответ timeline.
type timelineJSON struct {
	From     int64          `json:"from"`
	To       int64          `json:"to"`
	BucketNs int64          `json:"bucket_ns"`
	Total    int            `json:"total"`
	Rows     []timelineRow  `json:"rows"`
	Long     []timelineLong `json:"long"`
}

// timelineQuery — параметры timeline.
type timelineQuery struct {
	from, to int64
	px       int
	f        *issueFilter // только code и sev
}

func parseTimeline(v url.Values) (*timelineQuery, error) {
	q := &timelineQuery{px: analysis.SeriesPxDefault}
	f := &issueFilter{}
	sets := url.Values{"code": v["code"], "sev": v["sev"]}
	if err := f.parseSets(sets); err != nil {
		return nil, err
	}
	q.f = f
	var err error
	for _, p := range []struct {
		name string
		dst  *int64
	}{{"from", &q.from}, {"to", &q.to}} {
		if s := v.Get(p.name); s != "" {
			if *p.dst, err = strconv.ParseInt(s, 10, 64); err != nil {
				return nil, fmt.Errorf("%s: ожидается метка в нс, получено %q", p.name, s)
			}
		}
	}
	if s := v.Get("px"); s != "" {
		if q.px, err = strconv.Atoi(s); err != nil || q.px <= 0 {
			return nil, fmt.Errorf("px: ожидается положительное число, получено %q", s)
		}
		q.px = min(q.px, analysis.SeriesPxMax)
	}
	return q, nil
}

// errTimelineRange — from > to.
var errTimelineRange = errors.New("начало интервала позже конца")

// span — интервал захвата: от первого до последнего кадра файлов, без
// файлов — по событиям.
func (ix *issueIndex) span() (from, to int64) {
	from, to = math.MaxInt64, math.MinInt64
	for i := range ix.res.Files {
		fi := &ix.res.Files[i]
		if fi.Frames > 0 {
			from, to = min(from, fi.FirstTS), max(to, fi.LastTS)
		}
	}
	for i := range ix.start {
		from, to = min(from, ix.start[i]), max(to, ix.end[i])
	}
	if from > to {
		return 0, 0
	}
	return from, to
}

// timeline строит карту событий.
func (ix *issueIndex) timeline(q *timelineQuery) (*timelineJSON, error) {
	from, to := ix.span()
	if q.from != 0 {
		from = q.from
	}
	if q.to != 0 {
		to = q.to
	}
	if from > to {
		return nil, errTimelineRange
	}
	px := q.px
	bucket := max((to-from+int64(px))/int64(px), 1) // ceil((to − from + 1) / px)
	out := &timelineJSON{From: from, To: to, BucketNs: bucket, Rows: []timelineRow{}, Long: []timelineLong{}}

	// Разностные массивы по потоку и серьёзности: событие — два изменения.
	type diffs [3][]int32
	rows := map[int32]*diffs{}
	var long []int
	for i := range ix.code {
		if !ix.inTimeline(q.f, i, from, to) {
			continue
		}
		out.Total++
		d := rows[ix.stream[i]]
		if d == nil {
			d = &diffs{}
			rows[ix.stream[i]] = d
		}
		sev := ix.sev[i]
		if d[sev] == nil {
			d[sev] = make([]int32, px+1)
		}
		k0 := int((max(ix.start[i], from) - from) / bucket)
		k1 := int((min(ix.end[i], to) - from) / bucket)
		d[sev][k0]++
		d[sev][k1+1]--
		if ix.end[i]-ix.start[i] > bucket {
			long = append(long, i)
		}
	}
	for stream, d := range rows {
		row := timelineRow{Stream: int(stream)}
		for sev, diff := range d {
			if diff == nil {
				continue
			}
			var acc int32
			counts := diff[:px]
			for k := range counts {
				acc += diff[k]
				counts[k] = acc
			}
			switch analysis.Severity(sev) { //nolint:gosec // индекс 0…2
			case analysis.Error:
				row.E = counts
			case analysis.Warning:
				row.W = counts
			default:
				row.I = counts
			}
		}
		out.Rows = append(out.Rows, row)
	}
	slices.SortFunc(out.Rows, func(a, b timelineRow) int { return cmp.Compare(a.Stream, b.Stream) })
	out.Long = ix.mergeLong(long)
	return out, nil
}

// inTimeline — событие i проходит фильтр code/sev и пересекает [from, to].
func (ix *issueIndex) inTimeline(f *issueFilter, i int, from, to int64) bool {
	switch {
	case f.codes != nil && !f.codes[ix.code[i]]:
		return false
	case f.sevs != nil && !f.sevs[ix.sev[i]]:
		return false
	}
	return ix.end[i] >= from && ix.start[i] <= to
}

// mergeLong сливает перекрытые длинные события одного потока и кода.
func (ix *issueIndex) mergeLong(idx []int) []timelineLong {
	slices.SortFunc(idx, func(a, b int) int {
		if c := cmp.Compare(ix.stream[a], ix.stream[b]); c != 0 {
			return c
		}
		if c := cmp.Compare(ix.code[a], ix.code[b]); c != 0 {
			return c
		}
		return cmp.Compare(ix.start[a], ix.start[b])
	})
	out := []timelineLong{}
	var cur timelineLong
	var curSev analysis.Severity
	var curCode analysis.Code
	flush := func() {
		if cur.Count > 0 {
			cur.Severity = curSev.String()
			out = append(out, cur)
		}
	}
	for _, i := range idx {
		s, c := int(ix.stream[i]), ix.code[i]
		if cur.Count > 0 && s == cur.Stream && c == curCode && ix.start[i] <= cur.EndTS {
			cur.EndTS = max(cur.EndTS, ix.end[i])
			cur.Count++
			curSev = max(curSev, ix.sev[i])
			continue
		}
		flush()
		cur = timelineLong{
			Stream: s, Index: i, Code: c.String(), StartTS: ix.start[i], EndTS: ix.end[i], Count: 1,
		}
		curSev, curCode = ix.sev[i], c
	}
	flush()
	slices.SortStableFunc(out, func(a, b timelineLong) int { return cmp.Compare(a.StartTS, b.StartTS) })
	return out
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	_, _, _, ix := s.doneEntry(w, r)
	if ix == nil {
		return
	}
	q, err := parseTimeline(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := ix.timeline(q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}
