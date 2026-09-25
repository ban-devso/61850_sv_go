package report

import (
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// rfc3339Micro — RFC 3339 со смещением пояса и микросекундами (точность
// pcap); в UTC смещение — «Z».
const rfc3339Micro = "2006-01-02T15:04:05.000000Z07:00"

// Time — момент (метка кадра, нс Unix) в поясе отчёта. Нулевая метка —
// «нет значения»: строковые формы пусты.
type Time struct {
	ns  int64
	loc *time.Location
}

func newTime(ns int64, loc *time.Location) Time { return Time{ns: ns, loc: loc} }

// IsZero сообщает, что значения нет.
func (t Time) IsZero() bool { return t.ns == 0 }

// UnixNano — метка, нс Unix.
func (t Time) UnixNano() int64 { return t.ns }

// Time — момент в поясе отчёта.
func (t Time) Time() time.Time { return time.Unix(0, t.ns).In(t.location()) }

// Text — «2022-11-01 01:48:24.000363» в поясе отчёта, без обозначения пояса
// (для колонок, у которых пояс указан в шапке).
func (t Time) Text() string {
	if t.IsZero() {
		return ""
	}
	return analysis.FormatTimeIn(t.ns, t.location())
}

// String — Text с обозначением пояса: «2022-11-01 01:48:24.000363 MSK».
func (t Time) String() string {
	if t.IsZero() {
		return ""
	}
	return t.Text() + " " + t.Zone()
}

// RFC3339 — «2022-11-01T01:48:24.000363+03:00» (для JSON).
func (t Time) RFC3339() string {
	if t.IsZero() {
		return ""
	}
	return t.Time().Format(rfc3339Micro)
}

// Zone — обозначение пояса в этот момент: «MSK», «UTC» или «+05:30».
func (t Time) Zone() string { return analysis.ZoneLabel(t.ns, t.location()) }

func (t Time) location() *time.Location {
	if t.loc == nil {
		return time.UTC
	}
	return t.loc
}

// Zone — часовой пояс отчёта: имя IANA (или «Local», «UTC»), обозначение
// и смещение от UTC в момент начала захвата.
type Zone struct {
	Name   string // "Europe/Moscow"
	Abbrev string // "MSK"; без сокращения в базе — смещение, как Offset
	Offset string // "+03:00"
}

// newZone описывает пояс loc в момент ts (нс Unix).
func newZone(loc *time.Location, ts int64) Zone {
	return Zone{
		Name:   loc.String(),
		Abbrev: analysis.ZoneLabel(ts, loc),
		Offset: time.Unix(0, ts).In(loc).Format("-07:00"),
	}
}

// String — «Europe/Moscow (MSK, UTC+03:00)», «UTC (UTC+00:00)», для шапки
// отчёта.
func (z Zone) String() string {
	if z.Abbrev == z.Offset || z.Abbrev == z.Name {
		return z.Name + " (UTC" + z.Offset + ")"
	}
	return z.Name + " (" + z.Abbrev + ", UTC" + z.Offset + ")"
}
