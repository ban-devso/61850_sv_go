package analysis

import (
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// PRP_SEQ_GAP [02, 3.4]: разрыв SeqNr в одной LAN у одного src MAC;
// метрики PRPMetrics по LAN [02, 3.5].

// syncPRPCodes — коды группы «синхронизация и PRP».
var syncPRPCodes = []Code{CodeSyncChange, CodePRPLanMissing, CodePRPSeqGap}

// wantGroupCodes — wantCodes только среди кодов группы: при потерях
// кадров события разрывов других групп (SMPCNT_GAP, STREAM_LOST…) ожидаемы
// и здесь не проверяются.
func wantGroupCodes(t testing.TB, res *Result, codes ...Code) {
	t.Helper()
	var got []Code
	for _, c := range syncPRPCodes {
		if res.Counts[c] > 0 {
			got = append(got, c)
		}
	}
	want := slices.Clone(codes)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("коды группы %v, ожидаются %v", got, want)
		for i := range res.Events[:min(len(res.Events), 10)] {
			ev := &res.Events[i]
			t.Logf("  %s %s src=%v кадры %d–%d count=%d", ev.Code, ev.Stream.SvID, ev.Source,
				ev.StartFrame, ev.EndFrame, ev.Count)
		}
	}
}

// lossA — потеря n кадров потока с кадра at в LAN lan.
func lossIn(lan uint8, at, n int) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectLoss, At: at, N: n, Lan: lan}
}

// badLSDU портит LSDUsize RCT у кадров с индексами idx (копия кадров).
func badLSDU(pkts []svtest.Packet, idx ...int) []svtest.Packet {
	out := slices.Clone(pkts)
	for _, i := range idx {
		p := &out[i]
		p.Data = slices.Clone(p.Data)
		off := len(p.Data) - 4
		v := binary.BigEndian.Uint16(p.Data[off:])
		binary.BigEndian.PutUint16(p.Data[off:], v&0xF000|(v+1)&0x0FFF)
	}
	return out
}

// resetSeq переписывает SeqNr кадров с индекса at: start, start+1, …
// (копия кадров).
func resetSeq(pkts []svtest.Packet, at int, start uint16) []svtest.Packet {
	out := slices.Clone(pkts)
	for i := at; i < len(out); i++ {
		p := &out[i]
		p.Data = slices.Clone(p.Data)
		p.Seq = start + uint16(i-at) //nolint:gosec // SeqNr по модулю 2¹⁶
		binary.BigEndian.PutUint16(p.Data[len(p.Data)-6:], p.Seq)
	}
	return out
}

func TestPRPSeqGap(t *testing.T) {
	type gap struct {
		src           Source
		start, end    uint64
		seqGap        int32
		before, after int64
		sev           Severity
		flags         EventFlags
	}
	two := func(defects ...svtest.Defect) []svtest.Packet {
		a := svtest.Generate(ethStream("AME7", macA, 2000), defects...)
		b := svtest.Generate(ethStream("AME8", macA, 2000), defects...)
		return renumberSeq(svtest.Mix(a, b), 100)
	}
	lanA := Source{0, LANA}
	tests := []struct {
		name  string
		files [][]svtest.Packet
		want  []gap
	}{
		{name: "чистый поток", files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000))}},
		{
			// SeqStart 65000: перенос SeqNr через 0 — не разрыв.
			name:  "перенос SeqNr",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 1000))},
		},
		{
			name:  "потеря 3 кадров",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000), lossIn(svtest.LanA, 500, 3))},
			// Кадры 0…499 — номера 1…500, после потери кадр 503 — номер 501.
			want: []gap{{lanA, 500, 501, 3, (65000 + 499) % 65536, (65000 + 503) % 65536, Warning, 0}},
		},
		{
			name:  "потеря на переносе SeqNr",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000), lossIn(svtest.LanA, 535, 2))},
			want:  []gap{{lanA, 535, 536, 2, 65534, 1, Warning, 0}},
		},
		{
			name:  "потеря в первые 50 мс файла: артефакт старта",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000), lossIn(svtest.LanA, 20, 1))},
			want:  []gap{{lanA, 20, 21, 1, 65019, 65021, Info, FlagStartArtifact}},
		},
		{
			name: "дубль и перестановка — не разрыв",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000),
				svtest.Defect{Kind: svtest.DefectDuplicate, At: 700},
				svtest.Defect{Kind: svtest.DefectReorder, At: 1200})},
		},
		{
			// Разрыв выдаётся после следующего кадра: здесь он последний,
			// событие — в Finish.
			name:  "потеря перед последним кадром",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000), lossIn(svtest.LanA, 1997, 2))},
			want:  []gap{{lanA, 1997, 1998, 2, (65000 + 1996) % 65536, (65000 + 1999) % 65536, Warning, 0}},
		},
		{
			// Кадры 1200 и 1201 переставлены, кадр 1500 потерян: разрыв
			// 1199 → 1201 закрыт опоздавшим 1200.
			name: "перестановка и потеря",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000),
				svtest.Defect{Kind: svtest.DefectReorder, At: 1200}, lossIn(svtest.LanA, 1500, 1))},
			want: []gap{{lanA, 1500, 1501, 1, (65000 + 1499) % 65536, (65000 + 1501) % 65536, Warning, 0}},
		},
		{
			// С кадра 1000 SeqNr начинается с 100 (перезапуск источника);
			// кадр 1500 потерян: разрыв от нового счёта.
			name:  "перезапуск SeqNr и потеря",
			files: [][]svtest.Packet{slices.Delete(resetSeq(svtest.Generate(ethStream("AMU1", macA, 2000)), 1000, 100), 1500, 1501)},
			want:  []gap{{lanA, 1500, 1501, 1, 599, 601, Warning, 0}},
		},
		{
			name: "пауза публикации: SeqNr не расходуется",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 8000),
				svtest.Defect{Kind: svtest.DefectPause, At: 4000, Dur: time.Second})},
		},
		{
			name:  "два svID одного MAC, чистый",
			files: [][]svtest.Packet{two()},
		},
		{
			// Кадры смеси 1000 и 1001 (AME7 и AME8 кадра 500): одна потеря
			// двух кадров MAC — одно событие у svID следующего кадра.
			name:  "два svID одного MAC, потеря двух кадров MAC",
			files: [][]svtest.Packet{slices.Delete(two(), 1000, 1002)},
			want:  []gap{{lanA, 1000, 1001, 2, 1099, 1102, Warning, 0}},
		},
		{
			name: "пара A/B: потеря только в LAN A",
			files: func() [][]svtest.Packet {
				eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 2000), lossIn(svtest.LanA, 800, 4)))
				return [][]svtest.Packet{eth0, eth1}
			}(),
			want: []gap{{lanA, 800, 801, 4, 799, 804, Warning, 0}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.files...)
			evs := eventsByCode(res)[CodePRPSeqGap]
			if len(evs) != len(tt.want) {
				t.Fatalf("PRP_SEQ_GAP: %d событий, ожидается %d: %+v", len(evs), len(tt.want), evs)
			}
			for i, w := range tt.want {
				ev := &evs[i]
				got := gap{ev.Source, ev.StartFrame, ev.EndFrame, ev.SeqGap, ev.Before, ev.After, ev.Severity, ev.Flags}
				if got != w || ev.Count != 1 || ev.EndTS <= ev.StartTS || ev.Dt != ev.EndTS-ev.StartTS {
					t.Errorf("событие %d: %+v (count %d, ts %d–%d, dt %d), ожидается %+v",
						i, got, ev.Count, ev.StartTS, ev.EndTS, ev.Dt, w)
				}
			}
			if res.Counts[CodeSyncChange] != 0 {
				t.Errorf("лишние события группы: %v", gotCodes(res))
			}
		})
	}
}

// TestPRPSeqGapNoASDU: кадр с RCT без валидных ASDU расходует SeqNr:
// разрыва вокруг него нет, а разрыв перед ним выдаётся с ключом из одного
// src MAC (потока у кадра нет).
func TestPRPSeqGapNoASDU(t *testing.T) {
	c := ethStream("AMU1", macA, 2000)
	pkts := svtest.Generate(c)
	c.Template = &svtest.Frame{ASDUs: []svtest.ASDU{{FieldSize: map[byte]int{0x82: 3}}}}
	bad := svtest.Generate(c) // те же SeqNr и метки, ASDU невалидны
	withBad := func(pkts []svtest.Packet, idx int) []svtest.Packet {
		out := slices.Clone(pkts)
		out[idx].Data = bad[idx].Data
		return out
	}

	res := run(t, DefaultConfig(), withBad(pkts, 600))
	if n := res.Counts[CodePRPSeqGap]; n != 0 {
		t.Errorf("PRP_SEQ_GAP: %d, ожидается 0", n)
	}

	lost := slices.Delete(withBad(pkts, 600), 598, 600)
	res = run(t, DefaultConfig(), lost)
	evs := eventsByCode(res)[CodePRPSeqGap]
	if len(evs) != 1 {
		t.Fatalf("PRP_SEQ_GAP: %d событий, ожидается 1: %+v", len(evs), evs)
	}
	ev := &evs[0]
	if ev.Stream != (StreamKey{Src: macA}) || ev.StartFrame != 598 || ev.EndFrame != 599 || ev.SeqGap != 2 {
		t.Errorf("событие %+v", ev)
	}
}

func TestPRPMetrics(t *testing.T) {
	prp := svtest.Generate(svtest.StreamLE("AMU1", 3000), lossIn(svtest.LanA, 800, 4), lossIn(svtest.LanA, 1500, 1))
	eth0, eth1, prp0 := svtest.SplitPRP(prp)
	eth1 = badLSDU(eth1, 10, 11, 2000)
	res := run(t, DefaultConfig(), eth0, eth1, prp0)

	a := mustStream(t, res, "AMU1", Source{0, LANA})
	want := PRPMetrics{RCT: true, LANs: LANAB, A: PRPLANMetrics{Frames: 2995, SeqGaps: 2, SeqLost: 5}}
	if a.PRP != want {
		t.Errorf("LAN A: %+v, ожидается %+v", a.PRP, want)
	}
	b := mustStream(t, res, "AMU1", Source{1, LANB})
	want = PRPMetrics{RCT: true, LANs: LANAB, B: PRPLANMetrics{Frames: 3000, LSDUBad: 3}}
	if b.PRP != want {
		t.Errorf("LAN B: %+v, ожидается %+v", b.PRP, want)
	}
	n := mustStream(t, res, "AMU1", Source{2, LANNone})
	if n.PRP != (PRPMetrics{}) {
		t.Errorf("prp0: %+v, ожидается пустые", n.PRP)
	}
	c := mustStream(t, res, "AMU1", Source{CombinedFile, LANAB})
	want = PRPMetrics{
		RCT: true, LANs: LANAB,
		A: PRPLANMetrics{Frames: 2995, SeqGaps: 2, SeqLost: 5},
		B: PRPLANMetrics{Frames: 3000, LSDUBad: 3},
		// Первый отсчёт (до первой копии LAN B) в объединённый поток не идёт.
		Pairs: 2995, OnlyB: 5, OneLANShare: 5.0 / 2999,
	}
	if c.PRP != want {
		t.Errorf("объединённый: %+v, ожидается %+v", c.PRP, want)
	}

	other := svtest.StreamLE("AMU2", 100)
	other.PRP = &svtest.PRPConfig{Lans: []uint8{0xC}}
	res = run(t, DefaultConfig(), svtest.Generate(other))
	o := mustStream(t, res, "AMU2", Source{0, LANOther})
	if want := (PRPMetrics{RCT: true, LANs: LANOther, WrongLAN: 100}); o.PRP != want {
		t.Errorf("LanId 0xC: %+v, ожидается %+v", o.PRP, want)
	}
	wantCodes(t, res)
}
