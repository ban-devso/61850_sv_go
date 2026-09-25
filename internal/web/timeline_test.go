package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestTimeline(t *testing.T) {
	res, rep := synthIssues(1000)
	ms := int64(time.Millisecond)
	// Два перекрытых длинных события потока 0 (PUBLISHER_PAUSE): 0…300 мс
	// и 200…500 мс; событие 8 — длинное, но отдельно (600…750 мс).
	for _, e := range []struct {
		i          int
		start, end int64
	}{{0, 0, 300}, {4, 200, 500}, {8, 600, 750}} {
		res.Events[e.i].StartTS = issueBase + e.start*ms
		res.Events[e.i].EndTS = issueBase + e.end*ms
	}
	ix := newIssueIndex(res, rep)
	q := func(query string) *timelineJSON {
		t.Helper()
		v, _ := url.ParseQuery(query)
		tq, err := parseTimeline(v)
		if err != nil {
			t.Fatal(err)
		}
		out, err := ix.timeline(tq)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	out := q("px=10&from=" + i64(issueBase) + "&to=" + i64(issueBase+1000*ms-1))
	if out.BucketNs != 100*ms || out.Total != 1000 || len(out.Rows) != 5 {
		t.Fatalf("корзина %d, total %d, строк %d", out.BucketNs, out.Total, len(out.Rows))
	}
	if r := out.Rows[0]; r.Stream != -1 || r.E != nil || r.I != nil || len(r.W) != 10 {
		t.Fatalf("строка событий файла %+v", r)
	}
	sum := 0
	for _, r := range out.Rows {
		for _, c := range r.E {
			sum += int(c)
		}
	}
	// E — PUBLISHER_PAUSE и SMPCNT_GAP (~495), длинные — в нескольких корзинах.
	if sum < 490 {
		t.Fatalf("E всего %d", sum)
	}
	s0 := out.Rows[1]
	if s0.Stream != 0 || s0.E[0] < 3 || s0.E[4] < 1 {
		t.Fatalf("поток 0: %+v", s0.E)
	}
	if len(out.Long) != 2 {
		t.Fatalf("длинные %+v", out.Long)
	}
	l := out.Long[0]
	if l.Stream != 0 || l.Index != 0 || l.Count != 2 || l.EndTS != issueBase+500*ms ||
		l.Code != "PUBLISHER_PAUSE" || l.Severity != "E" {
		t.Fatalf("слитое длинное %+v", l)
	}
	if out.Long[1].Index != 8 || out.Long[1].Count != 1 {
		t.Fatalf("второе длинное %+v", out.Long[1])
	}

	out = q("px=10&sev=W&from=" + i64(issueBase) + "&to=" + i64(issueBase+1000*ms-1))
	for _, r := range out.Rows {
		if r.E != nil || r.I != nil {
			t.Fatalf("фильтр W: %+v", r)
		}
	}
	out = q("code=CAPTURE_LOSS")
	if out.Total != 250 || len(out.Long) != 0 || out.BucketNs < 1 {
		t.Fatalf("CAPTURE_LOSS по всему захвату: total %d, корзина %d", out.Total, out.BucketNs)
	}
	for _, bad := range []string{"px=x", "sev=Q", "from=a", "from=10&to=5"} {
		v, _ := url.ParseQuery(bad)
		tq, err := parseTimeline(v)
		if err == nil {
			_, err = ix.timeline(tq)
		}
		if err == nil {
			t.Errorf("%s: ожидалась ошибка", bad)
		}
	}
}

func TestTimelineHTTP(t *testing.T) {
	ts := newTestServer(t)
	eth0, eth1 := pairFiles(t)
	id := ts.upload("?count=2", namedFile{"eth0.pcap", eth0}, namedFile{"eth1.pcap", eth1})
	ts.wait(id)
	var out timelineJSON
	ts.getJSON("/api/analyses/"+id+"/timeline?px=100", http.StatusOK, &out)
	if out.Total != 2 || len(out.Rows) == 0 || len(out.Rows[0].E) != 100 || out.BucketNs == 0 {
		t.Fatalf("timeline %+v", out)
	}
	code, _ := ts.do(http.MethodGet, "/api/analyses/"+id+"/timeline?px=-1", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("плохой px: код %d", code)
	}
}

// BenchmarkTimeline — карта 100 000 событий на 1000 точек: требование —
// ответ меньше 1 МБ и быстрее 100 мс.
func BenchmarkTimeline(b *testing.B) {
	res, rep := synthIssues(100_000)
	for i := range res.Events {
		if i%50 == 0 { // часть событий длинные
			res.Events[i].EndTS += int64(2 * time.Second)
		}
	}
	ix := newIssueIndex(res, rep)
	tq, err := parseTimeline(url.Values{})
	if err != nil {
		b.Fatal(err)
	}
	out, err := ix.timeline(tq)
	if err != nil {
		b.Fatal(err)
	}
	data, _ := json.Marshal(out)
	b.ReportAllocs()
	for b.Loop() {
		out, _ := ix.timeline(tq)
		if _, err := json.Marshal(out); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(len(data))/1024, "KB")
}
