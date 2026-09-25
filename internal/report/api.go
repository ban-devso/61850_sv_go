package report

// Части JSON отчёта по отдельности — для web API [06]: те же модели,
// что и в WriteJSON, без сборки документа целиком.

// Summary — шапка отчёта: всё, кроме потоков и событий, и их число.
type Summary struct {
	SchemaVersion    string            `json:"schema_version"`
	Tool             jsonTool          `json:"tool"`
	Run              jsonRun           `json:"run"`
	Files            []jsonFile        `json:"files"`
	Counts           map[string]uint64 `json:"counts"`
	CountsBySeverity jsonSeverity      `json:"counts_by_severity"`
	Overflow         bool              `json:"overflow"`
	StreamsTotal     int               `json:"streams_total"`
	EventsTotal      int               `json:"events_total"`
}

// Summary возвращает шапку отчёта.
func (r *Report) Summary() Summary {
	return Summary{
		SchemaVersion: r.SchemaVersion,
		Tool:          jsonTool(r.Tool),
		Run: jsonRun{
			AnalyzedAt: r.AnalyzedAt.RFC3339(), AnalyzedAtTS: r.AnalyzedAt.UnixNano(),
			DurationNs: int64(r.Duration), TimeZone: jsonZone(r.Zone),
		},
		Files:            r.filesJSON(),
		Counts:           r.countsJSON(),
		CountsBySeverity: jsonSeverity{E: r.Counts.E, W: r.Counts.W, I: r.Counts.I},
		Overflow:         r.Overflow,
		StreamsTotal:     len(r.Streams),
		EventsTotal:      r.NumEvents(),
	}
}

// ZoneJSON — пояс отчёта, как run.timezone: {name, abbrev, offset}.
func (r *Report) ZoneJSON() any { return jsonZone(r.Zone) }

// StreamJSON — поток i в виде элемента streams[] JSON отчёта.
func (r *Report) StreamJSON(i int) any { return streamJSON(&r.Streams[i]) }

// IndexedEvent — событие JSON отчёта со сквозным номером index.
type IndexedEvent struct {
	Index int `json:"index"`
	jsonEvent
}

// IndexedEvent возвращает событие i (0 ≤ i < NumEvents) для API.
func (r *Report) IndexedEvent(i int) IndexedEvent {
	ev := r.Event(i)
	return IndexedEvent{Index: i, jsonEvent: eventJSON(&ev)}
}

// EventStream — индекс потока события i в Streams, −1 — событие файла.
// В отличие от Event, не строит текст.
func (r *Report) EventStream(i int) int {
	if k, ok := r.streamIndex(&r.res.Events[i]); ok {
		return k
	}
	return -1
}
