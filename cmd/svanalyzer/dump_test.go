package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Синтетический дамп для тестов dump, по времени:
//
//	MU01 — 3 кадра по LAN A и B (6 строк), VLAN priority 4 VID 0;
//	MU02 — 2 кадра без PRP, два тега VLAN, Simulate;
//	BAD  — кадр с noASDU 2 при одном ASDU и неверным LSDUsize;
//	кадр IPv4 — не SV, не выводится.
const (
	linesMU01 = 6
	linesMU02 = 2
	linesAll  = linesMU01 + linesMU02 + 1
)

func testDump(t *testing.T) string {
	t.Helper()
	mu01 := svtest.Generate(svtest.StreamLE("MU01", 3))
	mu02 := svtest.Generate(svtest.StreamConfig{
		SvID: "MU02", APPID: 0x4001, NoASDU: 1, Channels: 4, SmpSynch: 2, ConfRev: 5,
		VLANs:    []svtest.VLAN{{Priority: 5, VID: 100}, {Priority: 3, VID: 7}},
		Frames:   2,
		Template: &svtest.Frame{Simulate: true},
	})
	pkts := svtest.Mix(mu01, mu02)
	last := pkts[len(pkts)-1].TS

	bad := svtest.NewFrame("BAD", 7)
	bad.NoASDU = 2
	bad.PRP = &svtest.PRP{SeqNr: 9, LanID: svtest.LanB, LSDUSize: 5}
	ipv4 := slices.Concat(svtest.DstMAC[:], svtest.SrcMAC[:], []byte{0x08, 0x00, 0x45, 0, 0, 0})
	pkts = append(pkts,
		svtest.Packet{TS: last + 1000, Data: bad.Encode()},
		svtest.Packet{TS: last + 2000, Data: ipv4},
	)
	return svtest.TempPcap(t, "dump.pcap", pkts)
}

// parseLines разбирает JSON Lines; неизвестные поля — ошибка.
func parseLines(t *testing.T, out []byte) []dumpLine {
	t.Helper()
	var lines []dumpLine
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var l dumpLine
		if err := dec.Decode(&l); err != nil {
			t.Fatalf("строка %q: %v", sc.Text(), err)
		}
		lines = append(lines, l)
	}
	return lines
}

func svIDs(lines []dumpLine) []string {
	ids := make([]string, 0, len(lines))
	for i := range lines {
		ids = append(ids, lines[i].ASDU[0].SvID)
	}
	return ids
}

func TestDump(t *testing.T) {
	path := testDump(t)

	tests := []struct {
		name  string
		args  []string
		check func(t *testing.T, lines []dumpLine)
	}{
		{
			name: "все кадры SV",
			args: []string{path},
			check: func(t *testing.T, lines []dumpLine) {
				if len(lines) != linesAll {
					t.Fatalf("строк %d, ожидалось %d", len(lines), linesAll)
				}
				for i := 1; i < len(lines); i++ {
					if lines[i].N <= lines[i-1].N || lines[i].TS < lines[i-1].TS {
						t.Errorf("строка %d: номер %d, ts %d не по порядку", i, lines[i].N, lines[i].TS)
					}
				}
			},
		},
		{
			name: "limit",
			args: []string{"--limit", "2", path},
			check: func(t *testing.T, lines []dumpLine) {
				if len(lines) != 2 || lines[0].N != 1 || lines[1].N != 2 {
					t.Fatalf("строки %+v", lines)
				}
			},
		},
		{
			name: "флаги после файла",
			args: []string{path, "-limit=1", "-svid", "MU02"},
			check: func(t *testing.T, lines []dumpLine) {
				if len(lines) != 1 || lines[0].ASDU[0].SvID != "MU02" {
					t.Fatalf("строки %+v", lines)
				}
			},
		},
		{
			name: "svid",
			args: []string{"--svid", "MU02", path},
			check: func(t *testing.T, lines []dumpLine) {
				if got := svIDs(lines); !slices.Equal(got, []string{"MU02", "MU02"}) {
					t.Fatalf("svID %v", got)
				}
				l := lines[0]
				want := []dumpVLAN{{Priority: 5, VID: 100}, {Priority: 3, VID: 7}}
				if !slices.Equal(l.VLAN, want) || l.PRP != nil || !l.Simulate || l.APPID != "0x4001" {
					t.Errorf("строка %+v", l)
				}
				a := l.ASDU[0]
				if a.SmpSynch != 2 || a.ConfRev != 5 || a.Channels != 4 || !a.Valid {
					t.Errorf("ASDU %+v", a)
				}
			},
		},
		{
			name: "svid без совпадений",
			args: []string{"--svid", "NONE", path},
			check: func(t *testing.T, lines []dumpLine) {
				if len(lines) != 0 {
					t.Fatalf("строк %d", len(lines))
				}
			},
		},
		{
			name: "PRP LAN A и B",
			args: []string{"--svid", "MU01", path},
			check: func(t *testing.T, lines []dumpLine) {
				if len(lines) != linesMU01 {
					t.Fatalf("строк %d", len(lines))
				}
				lans := map[string]int{}
				for _, l := range lines {
					if l.PRP == nil || !l.PRP.LSDUOK || len(l.Problems) != 0 {
						t.Fatalf("строка %+v", l)
					}
					lans[l.PRP.LAN]++
				}
				if lans["A"] != 3 || lans["B"] != 3 {
					t.Errorf("LAN %v", lans)
				}
			},
		},
		{
			name: "проблемы формата",
			args: []string{"--svid", "BAD", path},
			check: func(t *testing.T, lines []dumpLine) {
				if len(lines) != 1 {
					t.Fatalf("строк %d", len(lines))
				}
				l := lines[0]
				if !slices.Equal(l.Problems, []string{"NOASDU_MISMATCH", "PRP_LSDU_BAD"}) {
					t.Errorf("проблемы %v", l.Problems)
				}
				if l.NoASDU != 2 || l.PRP == nil || l.PRP.LSDUOK || l.PRP.LAN != "B" ||
					l.PRP.SeqNr != 9 || l.PRP.LSDU != 5 {
					t.Errorf("строка %+v", l)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			args := append([]string{"dump"}, tt.args...)
			if err := run(t.Context(), args, &out, &errOut); err != nil {
				t.Fatalf("ошибка: %v; stderr: %s", err, errOut.String())
			}
			tt.check(t, parseLines(t, out.Bytes()))
		})
	}
}

// TestDumpLine сверяет строку целиком: имена и порядок полей, формат
// времени и MAC.
func TestDumpLine(t *testing.T) {
	f := svtest.NewFrame("MU01", 3999)
	f.PRP = &svtest.PRP{SeqNr: 777, LanID: svtest.LanA, LSDUSize: -1}
	ts := time.Date(2022, 11, 1, 1, 2, 3, 4005, time.UTC).UnixNano()
	path := svtest.TempPcap(t, "one.pcap", []svtest.Packet{{TS: ts, Data: f.Encode()}})

	var out, errOut bytes.Buffer
	if err := run(t.Context(), []string{"dump", path}, &out, &errOut); err != nil {
		t.Fatalf("ошибка: %v", err)
	}
	// pcap хранит микросекунды: 4005 нс → 4000 нс.
	want := `{"n":1,"time":"2022-11-01T01:02:03.000004000Z","ts":1667264523000004000,` +
		`"src":"9c:d3:32:00:00:01","dst":"01:0c:cd:04:00:00",` +
		`"vlan":[{"priority":4,"vid":0}],"appid":"0x4000","length":` + lengthOf(t, &f) + `,` +
		`"simulate":false,"prp":{"lan":"A","seqnr":777,"lsdu":` + lsduOf(t, &f) + `,"lsdu_ok":true},` +
		`"noasdu":1,"asdu":[{"svid":"MU01","smpcnt":3999,"confrev":1,"smpsynch":1,` +
		`"channels":8,"valid":true}],"problems":[]}` + "\n"
	if out.String() != want {
		t.Errorf("строка\n%s\nожидалась\n%s", out.String(), want)
	}
}

// TestDumpPRP0: трейлер PRP-0 выводится только с --prp0 и помечается
// "prp0": true.
func TestDumpPRP0(t *testing.T) {
	c := svtest.StreamLE("MU01", 2)
	c.PRP.PRP0 = true
	path := svtest.TempPcap(t, "prp0.pcap", svtest.Generate(c))
	for _, tt := range []struct {
		args []string
		want int // строк с PRP-0
	}{
		{[]string{"dump", path}, 0},
		{[]string{"dump", path, "--prp0"}, 4},
	} {
		var out, errOut bytes.Buffer
		if err := run(t.Context(), tt.args, &out, &errOut); err != nil {
			t.Fatalf("%v: %v", tt.args, err)
		}
		n := 0
		for _, l := range parseLines(t, out.Bytes()) {
			if l.PRP != nil && l.PRP.PRP0 && l.PRP.LSDUOK {
				n++
			} else if l.PRP != nil {
				t.Errorf("%v: PRP %+v", tt.args, l.PRP)
			}
		}
		if n != tt.want {
			t.Errorf("%v: строк с PRP-0 %d, ожидалось %d", tt.args, n, tt.want)
		}
	}
}

// lengthOf и lsduOf — поле Length и верный LSDUsize кадра f с одним тегом
// VLAN: оба равны длине кадра без MAC, VLAN и EtherType (18 байт), Length —
// без RCT.
func lengthOf(t *testing.T, f *svtest.Frame) string {
	t.Helper()
	g := *f
	g.PRP = nil
	return strconv.Itoa(len(g.Encode()) - 18)
}

func lsduOf(t *testing.T, f *svtest.Frame) string {
	t.Helper()
	return strconv.Itoa(len(f.Encode()) - 18)
}

func TestDumpErrors(t *testing.T) {
	path := testDump(t)

	tests := []struct {
		name string
		args []string
	}{
		{name: "нет файла", args: []string{"dump"}},
		{name: "два файла", args: []string{"dump", path, path}},
		{name: "несуществующий файл", args: []string{"dump", path + ".нет"}},
		{name: "не дамп", args: []string{"dump", "dump_test.go"}},
		{name: "отрицательный limit", args: []string{"dump", "--limit", "-1", path}},
		{name: "limit не число", args: []string{"dump", "--limit", "x", path}},
		{name: "неизвестный флаг", args: []string{"dump", "--foo", path}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			if err := run(t.Context(), tt.args, &out, &errOut); err == nil {
				t.Fatal("ожидалась ошибка")
			}
			if out.Len() != 0 {
				t.Errorf("вывод в stdout: %q", out.String())
			}
		})
	}
}

func TestDumpHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run(t.Context(), []string{"dump", "-h"}, &out, &errOut); err != nil {
		t.Fatalf("ошибка: %v", err)
	}
	if !strings.Contains(errOut.String(), "-limit") || out.Len() != 0 {
		t.Errorf("stdout %q, stderr %q", out.String(), errOut.String())
	}
}
