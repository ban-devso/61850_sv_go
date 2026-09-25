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

// Разрыв SeqNr на кадре, переход на котором стал событием разрыва потока,
// — атрибут SeqGap этого события, а не PRP_SEQ_GAP [PLAN, уточнения п. 8]:
// в gap.attr — ожидаемый код события разрыва (0 — ожидается PRP_SEQ_GAP).
// Метрики SeqGaps/SeqLost учитывают все разрывы SeqNr.
func TestPRPSeqGap(t *testing.T) {
	type gap struct {
		src           Source
		start, end    uint64
		seqGap        int32
		before, after int64
		sev           Severity
		flags         EventFlags
		attr          Code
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
			want: []gap{{lanA, 500, 501, 3, (65000 + 499) % 65536, (65000 + 503) % 65536, Error, 0, CodeSmpCntGap}},
		},
		{
			name:  "потеря на переносе SeqNr",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000), lossIn(svtest.LanA, 535, 2))},
			want:  []gap{{lanA, 535, 536, 2, 65534, 1, Error, 0, CodeSmpCntGap}},
		},
		{
			name:  "потеря в первые 50 мс файла: артефакт старта",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000), lossIn(svtest.LanA, 20, 1))},
			want:  []gap{{lanA, 20, 21, 1, 65019, 65021, Info, FlagStartArtifact, CodeCaptureLoss}},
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
			want: []gap{{
				lanA, 1997, 1998, 2, (65000 + 1996) % 65536, (65000 + 1999) % 65536, Error, 0,
				CodeSmpCntGap,
			}},
		},
		{
			// Кадры 1200 и 1201 переставлены, кадр 1500 потерян: разрыв
			// 1199 → 1201 закрыт опоздавшим 1200.
			name: "перестановка и потеря",
			files: [][]svtest.Packet{svtest.Generate(ethStream("AMU1", macA, 2000),
				svtest.Defect{Kind: svtest.DefectReorder, At: 1200}, lossIn(svtest.LanA, 1500, 1))},
			want: []gap{{
				lanA, 1500, 1501, 1, (65000 + 1499) % 65536, (65000 + 1501) % 65536, Error, 0,
				CodeSmpCntGap,
			}},
		},
		{
			// С кадра 1000 SeqNr начинается с 100 (перезапуск источника);
			// кадр 1500 потерян: разрыв от нового счёта.
			name:  "перезапуск SeqNr и потеря",
			files: [][]svtest.Packet{slices.Delete(resetSeq(svtest.Generate(ethStream("AMU1", macA, 2000)), 1000, 100), 1500, 1501)},
			want:  []gap{{lanA, 1500, 1501, 1, 599, 601, Error, 0, CodeSmpCntGap}},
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
			// двух кадров MAC; следующий кадр (AME7) — разрыв потока, у обоих
			// потоков файла сразу — CAPTURE_LOSS.
			name:  "два svID одного MAC, потеря двух кадров MAC",
			files: [][]svtest.Packet{slices.Delete(two(), 1000, 1002)},
			want:  []gap{{lanA, 1000, 1001, 2, 1099, 1102, Info, 0, CodeCaptureLoss}},
		},
		{
			// Потерян кадр смеси 1001 (AME8 кадра 500): разрыв SeqNr
			// закрывает кадр AME7 без разрыва потока — PRP_SEQ_GAP; у AME8
			// разрыв потока на следующем его кадре (атрибут SeqGap 1).
			name:  "два svID одного MAC, потеря кадра другого svID",
			files: [][]svtest.Packet{slices.Delete(two(), 1001, 1002)},
			want:  []gap{{lanA, 1001, 1002, 1, 1100, 1102, Warning, 0, 0}},
		},
		{
			name: "пара A/B: потеря только в LAN A",
			files: func() [][]svtest.Packet {
				eth0, eth1, _ := svtest.SplitPRP(svtest.Generate(svtest.StreamLE("AMU1", 2000), lossIn(svtest.LanA, 800, 4)))
				return [][]svtest.Packet{eth0, eth1}
			}(),
			want: []gap{{lanA, 800, 801, 4, 799, 804, Error, 0, CodeSmpCntGap}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, DefaultConfig(), tt.files...)
			evs := eventsByCode(res)[CodePRPSeqGap]
			var events []gap
			var gaps, lost uint64
			for _, w := range tt.want {
				gaps++
				lost += uint64(w.seqGap) //nolint:gosec // > 0
				if w.attr == 0 {
					events = append(events, w)
					continue
				}
				var found bool
				for _, ev := range eventsByCode(res)[w.attr] {
					if ev.Source == w.src && ev.EndFrame == w.end && ev.SeqGap == w.seqGap &&
						ev.Severity == w.sev && ev.Flags == w.flags {
						found = true
					}
				}
				if !found {
					t.Errorf("нет %s на кадре %d с SeqGap %d: %+v", w.attr, w.end, w.seqGap, eventsByCode(res)[w.attr])
				}
			}
			if len(evs) != len(events) {
				t.Fatalf("PRP_SEQ_GAP: %d событий, ожидается %d: %+v", len(evs), len(events), evs)
			}
			for i, w := range events {
				ev := &evs[i]
				got := gap{ev.Source, ev.StartFrame, ev.EndFrame, ev.SeqGap, ev.Before, ev.After, ev.Severity, ev.Flags, 0}
				if got != w || ev.Count != 1 || ev.EndTS <= ev.StartTS || ev.Dt != ev.EndTS-ev.StartTS {
					t.Errorf("событие %d: %+v (count %d, ts %d–%d, dt %d), ожидается %+v",
						i, got, ev.Count, ev.StartTS, ev.EndTS, ev.Dt, w)
				}
			}
			var mg, ml uint64
			for i := range res.Streams {
				if m := &res.Streams[i]; m.Source.File != CombinedFile && m.Source.LAN == LANA {
					mg, ml = m.PRP.A.SeqGaps, m.PRP.A.SeqLost
				}
			}
			if mg != gaps || ml != lost {
				t.Errorf("метрики SeqNr: разрывов %d, пропущено %d; ожидается %d, %d", mg, ml, gaps, lost)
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
	// LanId не A/B — PRP_WRONG_LAN на каждый кадр [PLAN, уточнения п. 19].
	wantCodes(t, res, CodePRPWrongLAN)
}

// supervision — кадр PRP supervision (EtherType 0x88FB) с RCT LAN lan
// от src; SeqNr ставит renumberSeq [05, 6.1].
func supervision(ts int64, src []byte, lan uint8) svtest.Packet {
	data := make([]byte, 60)
	copy(data, []byte{0x01, 0x15, 0x4E, 0x00, 0x01, 0x00})
	copy(data[6:12], src)
	binary.BigEndian.PutUint16(data[12:], svtest.PRPSuffix)
	binary.BigEndian.PutUint16(data[len(data)-4:], uint16(lan)<<12|uint16(len(data)-14))
	binary.BigEndian.PutUint16(data[len(data)-2:], svtest.PRPSuffix)
	return svtest.Packet{TS: ts, Data: data, Lan: lan}
}

// withSupervision вставляет после кадров с индексами at (по возрастанию)
// кадр supervision того же src MAC и LAN через 1 мкс и перенумеровывает
// SeqNr с start: supervision расходует SeqNr источника.
func withSupervision(pkts []svtest.Packet, start uint16, at ...int) []svtest.Packet {
	out := make([]svtest.Packet, 0, len(pkts)+len(at))
	j := 0
	for i := range pkts {
		out = append(out, pkts[i])
		if j < len(at) && at[j] == i {
			out = append(out, supervision(pkts[i].TS+1000, pkts[i].Data[6:12], pkts[i].Lan))
			j++
		}
	}
	return renumberSeq(out, start)
}

// TestPRPSeqGapSupervision: кадры не SV с RCT того же src MAC (supervision)
// расходуют SeqNr источника и учитываются ядром в счётчике (Source, src
// MAC): разрывов SeqNr из-за них нет, у паузы публикации SeqGap 0; потери
// SV по-прежнему видны. Supervision чужого MAC без SV ничего не даёт.
func TestPRPSeqGapSupervision(t *testing.T) {
	lanA := Source{0, LANA}
	gen := func(frames int, defects ...svtest.Defect) []svtest.Packet {
		return svtest.Generate(ethStream("AMU1", macA, frames), defects...)
	}
	t.Run("supervision между кадрами SV", func(t *testing.T) {
		res := run(t, DefaultConfig(), withSupervision(gen(2000), 65000, 300, 900, 1500))
		wantCodes(t, res)
		if m := mustStream(t, res, "AMU1", lanA); m.Frames != 2000 || m.PRP.A.SeqGaps != 0 {
			t.Errorf("кадров %d, разрывов SeqNr %d", m.Frames, m.PRP.A.SeqGaps)
		}
	})
	t.Run("supervision в паузе публикации", func(t *testing.T) {
		pkts := withSupervision(gen(8000, svtest.Defect{Kind: svtest.DefectPause, At: 4000, Dur: time.Second}),
			100, 3999)
		res := run(t, DefaultConfig(), pkts)
		wantCodes(t, res, CodePublisherPause)
		evs := eventsByCode(res)[CodePublisherPause]
		if len(evs) != 1 || evs[0].SeqGap != 0 || evs[0].Seconds != 1 {
			t.Errorf("PUBLISHER_PAUSE: %+v, ожидается одно с SeqGap 0", evs)
		}
	})
	t.Run("supervision и потеря 2 кадров SV", func(t *testing.T) {
		pkts := withSupervision(gen(2000), 100, 600)
		pkts = slices.Delete(pkts, 1001, 1003) // SV-кадры 1000 и 1001
		res := run(t, DefaultConfig(), pkts)
		// Разрыв SeqNr — атрибут разрыва потока [PLAN, уточнения п. 8].
		wantCodes(t, res, CodeSmpCntGap)
		evs := eventsByCode(res)[CodeSmpCntGap]
		if len(evs) != 1 || evs[0].SeqGap != 2 {
			t.Errorf("SMPCNT_GAP: %+v, ожидается одно с SeqGap 2", evs)
		}
	})
	t.Run("supervision чужого MAC", func(t *testing.T) {
		pkts := gen(2000)
		pkts = slices.Insert(pkts, 1000, supervision(pkts[999].TS+1000, macB[:], svtest.LanA))
		res := run(t, DefaultConfig(), renumberSeq(pkts, 100))
		wantCodes(t, res)
		if len(res.Streams) != 1 {
			t.Errorf("потоков %d: %v", len(res.Streams), streamList(res))
		}
	})
}
