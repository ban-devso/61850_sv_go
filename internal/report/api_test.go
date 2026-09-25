package report

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"
)

// TestAPIParts — части JSON для web API совпадают с WriteJSON.
func TestAPIParts(t *testing.T) {
	r := Build(pairResult(t), Options{Location: msk(t), Version: "test"})
	var buf bytes.Buffer
	if err := r.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}

	sum, err := json.Marshal(r.Summary())
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]json.RawMessage
	if err := json.Unmarshal(sum, &s); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema_version", "tool", "run", "files", "counts", "counts_by_severity", "overflow"} {
		if !bytes.Equal(compact(t, s[k]), compact(t, doc[k])) {
			t.Errorf("%s: %s ≠ %s", k, s[k], doc[k])
		}
	}
	if string(s["streams_total"]) != strconv.Itoa(len(r.Streams)) || string(s["events_total"]) == "0" {
		t.Errorf("итоги: %s %s", s["streams_total"], s["events_total"])
	}

	var streams, events []json.RawMessage
	if err := json.Unmarshal(doc["streams"], &streams); err != nil {
		t.Fatal(err)
	}
	for i := range r.Streams {
		b, err := json.Marshal(r.StreamJSON(i))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, compact(t, streams[i])) {
			t.Errorf("поток %d отличается", i)
		}
	}
	if err := json.Unmarshal(doc["events"], &events); err != nil {
		t.Fatal(err)
	}
	for i := range r.NumEvents() {
		b, err := json.Marshal(r.IndexedEvent(i))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		if string(m["index"]) != strconv.Itoa(i) {
			t.Errorf("событие %d: index %s", i, m["index"])
		}
		delete(m, "index")
		var want map[string]json.RawMessage
		if err := json.Unmarshal(events[i], &want); err != nil {
			t.Fatal(err)
		}
		for k, v := range want {
			if !bytes.Equal(compact(t, m[k]), compact(t, v)) {
				t.Errorf("событие %d, %s: %s ≠ %s", i, k, m[k], v)
			}
		}
		if len(m) != len(want) {
			t.Errorf("событие %d: полей %d, в отчёте %d", i, len(m), len(want))
		}
		if ev := r.Event(i); r.EventStream(i) != ev.Stream {
			t.Errorf("событие %d: поток %d ≠ %d", i, r.EventStream(i), ev.Stream)
		}
	}
}

func compact(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
