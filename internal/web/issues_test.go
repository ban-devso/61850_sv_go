package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

// issueBase — метка первого события синтетического набора.
const issueBase = int64(1667260800_000000000)

var issueCodes = []analysis.Code{
	analysis.CodePublisherPause, analysis.CodeTimeJitter, analysis.CodeCaptureLoss, analysis.CodeSmpCntGap,
}

// synthIssues — результат с n событиями: 4 потока AMU0…AMU3 по очереди,
// коды по кругу, событие i — [base + i мс, + 100 мкс]; каждое 100-е —
// событие файла CAPTURE_TIME_BACK.
func synthIssues(n int) (*analysis.Result, *report.Report) {
	res := &analysis.Result{Files: []analysis.FileInfo{{Name: "eth0.pcap", FirstTS: issueBase}}}
	for k := range 4 {
		res.Streams = append(res.Streams, analysis.StreamMetrics{
			Key:    analysis.StreamKey{SvID: "AMU" + string(rune('0'+k)), Src: [6]byte{0x9C, 0xD3, 0x32, 0, 0, byte(k)}},
			Source: analysis.Source{File: 0, LAN: analysis.LANA},
		})
	}
	res.Events = make([]analysis.Event, n)
	for i := range res.Events {
		ev := &res.Events[i]
		ts := issueBase + int64(i)*int64(time.Millisecond)
		*ev = analysis.Event{
			Code: issueCodes[i%len(issueCodes)], StartTS: ts, EndTS: ts + 100_000, Count: 1,
			StartFrame: uint64(i) + 1, EndFrame: uint64(i) + 2, //nolint:gosec // i ≥ 0
			Dt: 1_000_448_000,
		}
		if i%100 == 99 {
			ev.Code = analysis.CodeCaptureTimeBack
		} else {
			m := &res.Streams[i%4]
			ev.Stream, ev.Source, ev.FrameLAN = m.Key, m.Source, analysis.LANA
		}
		ev.Severity = ev.Code.DefaultSeverity()
	}
	rep := report.Build(res, report.Options{Location: time.UTC})
	return res, rep
}

func TestIssuesFilter(t *testing.T) {
	res, rep := synthIssues(1000)
	ix := newIssueIndex(res, rep)
	ms := int64(time.Millisecond)
	count := func(keep func(i int) bool) int {
		n := 0
		for i := range res.Events {
			if keep(i) {
				n++
			}
		}
		return n
	}
	code := func(i int) analysis.Code { return res.Events[i].Code }
	tests := []struct {
		name  string
		query string
		total int
		first int // индекс первого события страницы, −1 — пусто
	}{
		{name: "без фильтра", query: "", total: 1000, first: 0},
		{name: "поток", query: "stream=2", total: count(func(i int) bool { return i%4 == 2 && i%100 != 99 }), first: 2},
		{name: "два потока", query: "stream=1,3", total: count(func(i int) bool { return i%2 == 1 && i%100 != 99 }), first: 1},
		{name: "события файла", query: "stream=-1", total: 10, first: 99},
		{name: "код", query: "code=TIME_JITTER", total: count(func(i int) bool { return code(i) == analysis.CodeTimeJitter }), first: 1},
		{
			name: "коды без учёта регистра", query: "code=time_jitter,CAPTURE_LOSS",
			total: count(func(i int) bool {
				return code(i) == analysis.CodeTimeJitter || code(i) == analysis.CodeCaptureLoss
			}), first: 1,
		},
		{name: "серьёзность I", query: "sev=I", total: count(func(i int) bool { return code(i) == analysis.CodeCaptureLoss }), first: 2},
		{
			name: "E и W", query: "sev=E,W",
			total: count(func(i int) bool { return code(i) != analysis.CodeCaptureLoss }), first: 0,
		},
		{name: "интервал", query: "from=" + i64(issueBase+10*ms+50_000) + "&to=" + i64(issueBase+20*ms), total: 11, first: 10},
		{name: "только from", query: "from=" + i64(issueBase+990*ms), total: 10, first: 990},
		{name: "q по svID", query: "q=amu3", total: count(func(i int) bool { return i%4 == 3 && i%100 != 99 }), first: 3},
		{name: "q по MAC", query: "q=9c:d3:32:00:00:01", total: count(func(i int) bool { return i%4 == 1 && i%100 != 99 }), first: 1},
		{name: "q по тексту", query: "q=" + url.QueryEscape("ПАУЗА"), total: count(func(i int) bool { return code(i) == analysis.CodePublisherPause }), first: 0},
		{name: "q без совпадений", query: "q=нет-такого", total: 0, first: -1},
		{name: "И", query: "stream=0&code=PUBLISHER_PAUSE&sev=E", total: count(func(i int) bool {
			return i%4 == 0 && code(i) == analysis.CodePublisherPause
		}), first: 0},
		{name: "страница", query: "offset=500&limit=10", total: 1000, first: 500},
		{name: "за концом", query: "offset=5000", total: 1000, first: -1},
		{name: "limit=0 — только total", query: "limit=0&code=TIME_JITTER", total: 250, first: -1},
		{name: "-time", query: "sort=-time", total: 1000, first: 999},
		{name: "sev: E первыми", query: "sort=sev", total: 1000, first: 0},
		{name: "sev: I в конце", query: "sort=sev&offset=999", total: 1000, first: 998},
		{name: "code: CAPTURE_LOSS первым", query: "sort=code", total: 1000, first: 2},
		{name: "stream", query: "sort=stream", total: 1000, first: 99},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := url.ParseQuery(tc.query)
			f, err := parseIssueFilter(v)
			if err != nil {
				t.Fatal(err)
			}
			total, page := ix.query(f)
			if total != tc.total {
				t.Fatalf("total %d, ожидалось %d", total, tc.total)
			}
			switch {
			case tc.first < 0 && len(page) != 0:
				t.Fatalf("страница %v", page[:min(len(page), 5)])
			case tc.first >= 0 && (len(page) == 0 || page[0] != tc.first):
				t.Fatalf("первое %v, ожидалось %d", page[:min(len(page), 5)], tc.first)
			}
			if len(page) > f.limit {
				t.Fatalf("страница %d > limit %d", len(page), f.limit)
			}
		})
	}
}

func TestIssuesBadParams(t *testing.T) {
	for _, q := range []string{
		"stream=x", "code=NO_SUCH", "sev=X", "from=abc", "to=1.5", "offset=-1", "limit=-1", "sort=size",
	} {
		v, _ := url.ParseQuery(q)
		if _, err := parseIssueFilter(v); err == nil {
			t.Errorf("%s: ожидалась ошибка", q)
		}
	}
	v, _ := url.ParseQuery("limit=100000")
	if f, err := parseIssueFilter(v); err != nil || f.limit != issuesLimitMax {
		t.Errorf("limit выше предела: %v %v", f, err)
	}
}

// TestIssuesHTTP — issues через API на анализе синтетического дампа.
func TestIssuesHTTP(t *testing.T) {
	ts := newTestServer(t)
	eth0, eth1 := pairFiles(t)
	id := ts.upload("?count=2", namedFile{"eth0.pcap", eth0}, namedFile{"eth1.pcap", eth1})
	ts.wait(id)
	var resp struct {
		Total  int `json:"total"`
		Offset int `json:"offset"`
		Limit  int `json:"limit"`
		Items  []struct {
			Index   int    `json:"index"`
			Code    string `json:"code"`
			SvID    string `json:"svid"`
			Message string `json:"message"`
		} `json:"items"`
	}
	ts.getJSON("/api/analyses/"+id+"/issues?code=PUBLISHER_PAUSE", http.StatusOK, &resp)
	if resp.Total != 2 || resp.Limit != issuesLimitDefault || len(resp.Items) != 2 {
		t.Fatalf("issues %+v", resp)
	}
	for _, it := range resp.Items {
		if it.Code != "PUBLISHER_PAUSE" || it.SvID != "AMU9" || it.Message == "" {
			t.Fatalf("событие %+v", it)
		}
	}
	ts.getJSON("/api/analyses/"+id+"/issues?limit=1&offset=1", http.StatusOK, &resp)
	if len(resp.Items) != 1 || resp.Items[0].Index != 1 || resp.Offset != 1 {
		t.Fatalf("страница %+v", resp)
	}
	code, b := ts.do(http.MethodGet, "/api/analyses/"+id+"/issues?sev=Q", nil)
	if code != http.StatusBadRequest || !strings.Contains(string(b), "sev") {
		t.Fatalf("плохой sev: %d %s", code, b)
	}
}

// BenchmarkIssues — фильтр issues на 200 000 событиях: требование [06] —
// быстрее 100 мс.
func BenchmarkIssues(b *testing.B) {
	res, rep := synthIssues(200_000)
	ix := newIssueIndex(res, rep)
	start := time.Now()
	ix.texts()
	b.Logf("строки поиска q для 200 000 событий: %v", time.Since(start))
	for _, q := range []string{
		"",
		"stream=1,2&code=PUBLISHER_PAUSE,TIME_JITTER&sev=E,W",
		"from=" + i64(issueBase+50_000*int64(time.Millisecond)) + "&to=" + i64(issueBase+60_000*int64(time.Millisecond)),
		"q=amu3",
		"q=" + url.QueryEscape("пауза") + "&sort=sev&offset=100000",
		"sort=code&limit=5000",
		"sort=-time&stream=3",
	} {
		b.Run(q, func(b *testing.B) {
			v, _ := url.ParseQuery(q)
			f, err := parseIssueFilter(v)
			if err != nil {
				b.Fatal(err)
			}
			ix.query(f) // порядки сортировки — один раз
			b.ReportAllocs()
			for b.Loop() {
				ix.query(f)
			}
		})
	}
}
