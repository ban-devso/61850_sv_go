package report

import (
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// TestBuild сверяет модель по синтетике: идентификация, формат, частота,
// smpCnt, паузы, моменты smpCnt = 0, PRP, время в поясе, события.
func TestBuild(t *testing.T) {
	res := pairResult(t)
	at := time.Date(2026, 9, 25, 10, 0, 0, 0, time.UTC)
	r := Build(res, Options{
		Location: msk(t), Vendor: testVendor, Version: "v1.2.3",
		AnalyzedAt: at, Duration: 1500 * time.Millisecond,
		Inputs: []Input{{Path: "/d/eth0.pcap", Size: 100}, {Path: "/d/eth1.pcap", Size: 200}},
	})
	if r.SchemaVersion != SchemaVersion || r.Tool != (Tool{Name: "svanalyzer", Version: "v1.2.3"}) ||
		r.AnalyzedAt.String() != "2026-09-25 13:00:00.000000 MSK" || r.Duration != 1500*time.Millisecond {
		t.Errorf("шапка %+v", r)
	}
	if r.Zone != (Zone{Name: "Europe/Moscow", Abbrev: "MSK", Offset: "+03:00"}) ||
		r.Zone.String() != "Europe/Moscow (MSK, UTC+03:00)" {
		t.Errorf("пояс %+v (%s)", r.Zone, r.Zone)
	}
	if len(r.Files) != 2 {
		t.Fatalf("файлов %d", len(r.Files))
	}
	if f := r.Files[1]; f.Index != 1 || f.Name != "eth1.pcap" || f.Path != "/d/eth1.pcap" || f.Size != 200 ||
		f.Frames != 24000 || f.SVFrames != 24000 || f.First.String() != "2022-11-01 03:00:00.975000 MSK" {
		t.Errorf("файл %+v", f)
	}

	s := findStream(t, r, "AMU9", "A")
	id := StreamID{
		SvID: "AMU9", Src: MAC{0x9C, 0xD3, 0x32, 0, 0, 9}, SrcVendor: "PLC Technology Ltd",
		Dst: MAC{0x01, 0x0C, 0xCD, 0x04, 0, 0}, APPID: 0x4000, VLANID: 0, VLANPriority: 4,
	}
	if s.ID != id || s.ID.Src.String() != "9c:d3:32:00:00:09" || s.ID.APPID.String() != "0x4000" {
		t.Errorf("идентификация %+v", s.ID)
	}
	if s.Source != (Source{File: 0, FileName: "eth0.pcap", LAN: "A"}) || s.Source.String() != "eth0.pcap, LAN A" {
		t.Errorf("источник %+v (%s)", s.Source, s.Source)
	}
	f := s.Format
	if f.Frames != 12000 || f.ASDUs != 12000 || f.NoASDU != 1 || f.NoASDUMin != 1 || f.NoASDUMax != 1 ||
		f.Tags != "80 82 83 85 87" || f.ChannelsMin != 8 || f.ChannelsMax != 8 ||
		f.HasSmpRate || f.HasRefrTm || f.HasGmIdentity || f.ConfRevFirst != 1 {
		t.Errorf("формат %+v", f)
	}
	if s.Rate.Rate != 4000 || s.Rate.By != "wrap" || s.Rate.ByText != "перенос smpCnt" || s.Rate.Mismatch ||
		s.Rate.Flags == nil {
		t.Errorf("частота %+v", s.Rate)
	}
	if c := s.SmpCnt; c.Min != 0 || c.Max != 3999 || !c.OrderOK || c.OrderText() != "корректен" {
		t.Errorf("smpCnt %+v", c)
	}
	if y := s.Sync; y.First != 1 || y.Last != 1 || y.Changes != 0 || y.Time[1] < 2*time.Second {
		t.Errorf("smpSynch %+v", y)
	}
	if tm := s.Timing; tm.Pauses != 1 || tm.WholeSecondPauses != 1 ||
		tm.PauseTime < 999*time.Millisecond || tm.PauseTime > 1001*time.Millisecond ||
		tm.DtP50 < 249*time.Microsecond || tm.DtP50 > 251*time.Microsecond || tm.NegativeDt != 0 {
		t.Errorf("интервалы и паузы %+v", tm)
	}
	z := s.SmpCnt0
	if z.Count != 3 || len(z.Times) != 3 || z.Truncated ||
		z.First.String() != "2022-11-01 03:00:01.000000 MSK" || z.Last.String() != "2022-11-01 03:00:04.000000 MSK" {
		t.Errorf("smpCnt = 0: %d, %s, %s, %v", z.Count, z.First, z.Last, z.Times)
	}
	if sp := s.Span; sp.First.String() != "2022-11-01 03:00:00.975000 MSK" ||
		sp.First.RFC3339() != "2022-11-01T03:00:00.975000+03:00" || sp.StartDelay != 0 {
		t.Errorf("края %+v", sp)
	}
	if p := s.PRP; !p.RCT || p.LANs != "A+B" || p.A.Frames != 12000 || p.B.Frames != 0 {
		t.Errorf("PRP %+v", p)
	}
	if s.Phase.Samples == 0 || s.Phase.Median != 0 {
		t.Errorf("φ %+v", s.Phase)
	}
	if s.Events.E == 0 {
		t.Errorf("событий потока %+v", s.Events)
	}
	if a1 := findStream(t, r, "AMU1", "A"); a1.Events != (SeverityCounts{}) || a1.Timing.Pauses != 0 {
		t.Errorf("AMU1: события %+v, паузы %d", a1.Events, a1.Timing.Pauses)
	}
	if ab := findStream(t, r, "AMU9", "A+B"); !ab.Source.Combined() || ab.Source.File != analysis.CombinedFile ||
		ab.Source.String() != "LAN A+B" || ab.PRP.LANs != "A+B" {
		t.Errorf("объединённый поток %+v, PRP %+v", ab.Source, ab.PRP)
	}

	// Событие паузы в LAN A: поток, источник, время в поясе.
	var pause *Event
	for ev := range r.Events() {
		if ev.Code == "PUBLISHER_PAUSE" && ev.Source.LAN == "A" {
			pause = &ev
			break
		}
	}
	if pause == nil {
		t.Fatal("нет PUBLISHER_PAUSE в LAN A")
	}
	if pause.Severity != "E" || pause.SeverityText() != "ошибка" || pause.SvID != "AMU9" ||
		pause.Src != s.ID.Src || pause.SrcVendor != "PLC Technology Ltd" || pause.Stream != s.Index ||
		pause.Source != s.Source || pause.Frame != s.Source || pause.Count != 1 ||
		pause.End.String() != "2022-11-01 03:00:03.225000 MSK" || pause.Before != 899 || pause.After != 900 ||
		!strings.HasPrefix(pause.Message, "пауза публикации 1000,") {
		t.Errorf("событие %+v", pause)
	}
	if r.NumEvents() != len(res.Events) || r.Event(pause.Index).Message != pause.Message {
		t.Errorf("событий %d, ожидается %d", r.NumEvents(), len(res.Events))
	}
	var pp *CodeCount
	for i := range r.Counts.ByCode {
		if r.Counts.ByCode[i].Code == "PUBLISHER_PAUSE" {
			pp = &r.Counts.ByCode[i]
		}
	}
	if pp == nil || pp.Total < 2 || pp.E != pp.Total || pp.Severity != "E" ||
		r.Counts.Total != r.Counts.E+r.Counts.W+r.Counts.I || r.Counts.E < pp.Total || r.Overflow {
		t.Errorf("счётчики %+v", r.Counts)
	}
}

// TestBuildDefaults: без пояса — локальный, без Vendor — пусто, без
// Inputs — пути и размеры пусты, без AnalyzedAt — текущее время.
func TestBuildDefaults(t *testing.T) {
	c := svtest.StreamLE("AMU1", 100)
	c.PRP = nil
	c.VLANs = nil
	res := analyze(t, []string{"prp0.pcap"}, svtest.Generate(c))
	before := time.Now()
	r := Build(res, Options{})
	if r.Zone.Name != time.Local.String() || r.AnalyzedAt.Time().Before(before.Add(-time.Second)) {
		t.Errorf("пояс %+v, время анализа %s", r.Zone, r.AnalyzedAt)
	}
	if len(r.Streams) != 1 {
		t.Fatalf("потоков %d", len(r.Streams))
	}
	s := r.Streams[0]
	if s.ID.SrcVendor != "" || s.ID.VLANID != -1 || s.ID.VLANPriority != -1 || s.Source.LAN != "none" ||
		s.Source.String() != "prp0.pcap" || s.PRP.RCT {
		t.Errorf("поток %+v", s)
	}
	if r.Files[0].Path != "" || r.Files[0].Size != 0 {
		t.Errorf("файл %+v", r.Files[0])
	}
}

// TestTime: человекочитаемое время, RFC 3339 со смещением и нс в поясах
// UTC, Europe/Moscow и локальном.
func TestTime(t *testing.T) {
	// Пауза AMU9, кадр 50107 [05, 11.3].
	ts := time.Date(2022, 10, 31, 22, 48, 24, 363_123, time.UTC).UnixNano()
	local := time.Unix(0, ts).In(time.Local)
	tests := []struct {
		name             string
		loc              *time.Location
		text, str, rfc   string
		zAbbrev, zOffset string
	}{
		{"UTC", time.UTC, "2022-10-31 22:48:24.000363", "2022-10-31 22:48:24.000363 UTC", "2022-10-31T22:48:24.000363Z", "UTC", "+00:00"},
		{
			"Europe/Moscow", msk(t), "2022-11-01 01:48:24.000363", "2022-11-01 01:48:24.000363 MSK",
			"2022-11-01T01:48:24.000363+03:00", "MSK", "+03:00",
		},
		{
			"Local", time.Local, local.Format("2006-01-02 15:04:05.000000"),
			local.Format("2006-01-02 15:04:05.000000 ") + analysis.ZoneLabel(ts, time.Local),
			local.Format("2006-01-02T15:04:05.000000Z07:00"), analysis.ZoneLabel(ts, time.Local), local.Format("-07:00"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tm := newTime(ts, tt.loc)
			if tm.Text() != tt.text || tm.String() != tt.str || tm.RFC3339() != tt.rfc || tm.UnixNano() != ts ||
				tm.IsZero() || !tm.Time().Equal(time.Unix(0, ts)) {
				t.Errorf("%q, %q, %q", tm.Text(), tm.String(), tm.RFC3339())
			}
			z := newZone(tt.loc, ts)
			if z.Abbrev != tt.zAbbrev || z.Offset != tt.zOffset || z.Name != tt.loc.String() {
				t.Errorf("пояс %+v", z)
			}
		})
	}
	if z := newTime(0, time.UTC); !z.IsZero() || z.String() != "" || z.RFC3339() != "" || z.Text() != "" {
		t.Errorf("нулевое время %q", z.String())
	}
	for _, tt := range []struct {
		z    Zone
		want string
	}{
		{newZone(time.UTC, ts), "UTC (UTC+00:00)"},
		{newZone(msk(t), ts), "Europe/Moscow (MSK, UTC+03:00)"},
		{Zone{Name: "Asia/Dubai", Abbrev: "+04:00", Offset: "+04:00"}, "Asia/Dubai (UTC+04:00)"},
	} {
		if got := tt.z.String(); got != tt.want {
			t.Errorf("пояс %q, ожидается %q", got, tt.want)
		}
	}
}

// TestCounts: итог по серьёзности учитывает серьёзность событий, а не только
// кода: артефакт старта PRP_SEQ_GAP — I, SMPCNT0_PHASE — W или E; события
// сверх лимита считаются с серьёзностью кода.
func TestCounts(t *testing.T) {
	res := &analysis.Result{Events: []analysis.Event{
		{Code: analysis.CodePRPSeqGap, Severity: analysis.Info, Count: 3},
		{Code: analysis.CodePRPSeqGap, Severity: analysis.Warning, Count: 1},
		{Code: analysis.CodePRPLanMissing, Severity: analysis.Info, Count: 2},
		{Code: analysis.CodeSmpCnt0Phase, Severity: analysis.Error, Count: 1},
		{Code: analysis.CodeSmpCnt0Phase, Severity: analysis.Warning, Count: 2},
	}}
	res.Counts[analysis.CodePRPSeqGap] = 5 // одно событие W сверх лимита
	res.Counts[analysis.CodePRPLanMissing] = 2
	res.Counts[analysis.CodeSmpCnt0Phase] = 3
	c := newCounts(res)
	if c.E != 1 || c.W != 4 || c.I != 5 || c.Total != 10 {
		t.Errorf("по серьёзности %+v", c)
	}
	want := []CodeCount{
		{Code: "SMPCNT0_PHASE", Severity: "W", E: 1, W: 2, Total: 3},
		{Code: "PRP_LAN_MISSING", Severity: "E", I: 2, Total: 2},
		{Code: "PRP_SEQ_GAP", Severity: "W", W: 2, I: 3, Total: 5},
	}
	if len(c.ByCode) != len(want) {
		t.Fatalf("по кодам %+v", c.ByCode)
	}
	for i := range want {
		if c.ByCode[i] != want[i] {
			t.Errorf("%d: %+v, ожидается %+v", i, c.ByCode[i], want[i])
		}
	}
}

// TestEventAttrs: основные атрибуты событий для CSV и xlsx.
func TestEventAttrs(t *testing.T) {
	tests := []struct {
		name string
		ev   analysis.Event
		want string
	}{
		{
			"пауза",
			analysis.Event{
				Code: analysis.CodePublisherPause, Before: 3996, After: 0, Dt: 1_000_448_000,
				LostByCnt: -3, LostByTime: 4000, SeqGap: 1, PhaseBefore: 881_500, PhaseAfter: 381_500, HasPhase: true,
			},
			"smpCnt до=3996; smpCnt после=0; dt=1000,4 мс; потеряно по smpCnt=-3; потеряно по времени=4000; " +
				"разрыв SeqNr=1; φ до=881,5 мкс; φ после=381,5 мкс",
		},
		{
			"пропуск секунд",
			analysis.Event{
				Code: analysis.CodeWholeSecondSkip, Before: 10, After: 11, Dt: 2_000_250_000, LostByTime: 8000, Seconds: 2,
			},
			"smpCnt до=10; smpCnt после=11; dt=2000,3 мс; потеряно по smpCnt=0; потеряно по времени=8000; N с=2",
		},
		{"назад", analysis.Event{Code: analysis.CodeSmpCntBack, Before: 5, After: 2}, "smpCnt до=5; smpCnt после=2"},
		{"дубль", analysis.Event{Code: analysis.CodeDuplicate, Before: 7, Dt: 27_000}, "smpCnt=7; dt=27 мкс"},
		{"метка назад", analysis.Event{Code: analysis.CodeCaptureTimeBack, Dt: -1_500_000}, "dt=−1,5 мс"},
		{
			"джиттер",
			analysis.Event{Code: analysis.CodeTimeJitter, Dt: 1_400_000, Before: 900_000, After: 1_400_000},
			"dt=1,4 мс; dt мин=900 мкс; dt макс=1,4 мс",
		},
		{"smpSynch", analysis.Event{Code: analysis.CodeSyncChange, Before: 1, After: 0}, "smpSynch до=1; smpSynch после=0"},
		{
			"фаза",
			analysis.Event{
				Code: analysis.CodeSmpCnt0Phase, Stream: analysis.StreamKey{SvID: "A"},
				Before: 500_000, After: 0, Dt: 500_000,
			},
			"φ=500 мкс; φ группы=0 мкс; расхождение=+500 мкс",
		},
		{
			"скачок фазы",
			analysis.Event{
				Code: analysis.CodeSmpCnt0Phase, Stream: analysis.StreamKey{SvID: "A"}, Flags: analysis.FlagPhaseJump,
				Before: 0, After: -1_200_000, Dt: -1_200_000,
			},
			"φ до=0 мкс; φ после=−1,2 мс; скачок=−1,2 мс",
		},
		{
			"две группы",
			analysis.Event{Code: analysis.CodeSmpCnt0Phase, Before: 500_000, After: 0, Dt: 500_000},
			"φ подгруппы=500 мкс; φ группы=0 мкс; расхождение=+500 мкс",
		},
		{
			"PRP_LAN_MISSING",
			analysis.Event{Code: analysis.CodePRPLanMissing, Before: 3998, After: 2, FrameLAN: analysis.LANB},
			"smpCnt с=3998; smpCnt по=2; есть в LAN=B",
		},
		{
			"PRP_SEQ_GAP",
			analysis.Event{Code: analysis.CodePRPSeqGap, Before: 970, After: 975, SeqGap: 4},
			"SeqNr до=970; SeqNr после=975; пропущено=4",
		},
		{"Length", analysis.Event{Code: analysis.CodeSVLengthBad, Before: 300, After: 290}, "Length=300; байт после EtherType=290"},
		{"поле", analysis.Event{Code: analysis.CodeASDUFieldSize, Before: 0x82, After: 3}, "тег=0x82; размер=3"},
		{"noASDU", analysis.Event{Code: analysis.CodeNoASDUMismatch, Before: 2, After: 1}, "noASDU заголовка=2; ASDU в кадре=1"},
		{
			"смена noASDU",
			analysis.Event{Code: analysis.CodeNoASDUMismatch, Before: 1, After: 2, Flags: analysis.FlagNoASDUChange},
			"noASDU до=1; noASDU после=2",
		},
		{"диапазон", analysis.Event{Code: analysis.CodeSmpCntRange, Before: 4000, After: 4005}, "частота=4000; smpCnt=4005"},
		{
			"quality",
			analysis.Event{Code: analysis.CodeQuality, Channel: 3, Before: 0, After: 0x802},
			"канал=3; quality до=0x0; quality после=0x802",
		},
		{
			"размер датасета",
			analysis.Event{Code: analysis.CodeDatasetSizeChange, Before: 64, After: 32},
			"seqData до, байт=64; seqData после, байт=32",
		},
		{"HSR", analysis.Event{Code: analysis.CodeHSRLSDUBad, Before: 10, After: 96}, "LSDUsize=10; ожидается=96"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := tt.ev
			if got := attrsText(eventAttrs(&ev)); got != tt.want {
				t.Errorf("атрибуты\n%q\nожидается\n%q", got, tt.want)
			}
		})
	}
	for c := analysis.Code(1); int(c) < analysis.NumCodes; c++ {
		if len(eventAttrs(&analysis.Event{Code: c})) == 0 {
			t.Errorf("%s без атрибутов", c)
		}
	}
}

func TestFlagsText(t *testing.T) {
	ev := Event{Flags: []string{"start_artifact", "sample_period_multiple", "x"}}
	if got := ev.FlagsText(); got != "артефакт старта захвата, кратно периоду отсчёта, x" {
		t.Errorf("флаги %q", got)
	}
	// У каждого флага событий есть текст.
	for _, f := range analysis.EventFlags(0xFFFF).Names() {
		if flagTexts[f] == "" {
			t.Errorf("флаг %s без текста", f)
		}
	}
	ev = Event{Flags: analysis.FlagCommonCause.Names()}
	if got := ev.FlagsText(); got != "общая причина: хост захвата или коммутатор" {
		t.Errorf("флаги %q", got)
	}
}

// TestPRPP1Attrs — атрибуты PRP_WRONG_LAN, PRP_LSDU_BAD, PRP_DUP_LEAK.
func TestPRPP1Attrs(t *testing.T) {
	tests := []struct {
		ev   analysis.Event
		want string
	}{
		{analysis.Event{Code: analysis.CodePRPWrongLAN, Before: 0xB, After: 0xA}, "LanId=0xB; LanId сети файла=0xA"},
		{analysis.Event{Code: analysis.CodePRPWrongLAN, Before: 0xC}, "LanId=0xC; LanId сети файла=—"},
		{analysis.Event{Code: analysis.CodePRPLSDUBad, Before: 61, After: 60}, "LSDUsize=61; ожидается=60"},
		{analysis.Event{Code: analysis.CodePRPDupLeak, Before: 3619, Dt: 27_000}, "smpCnt=3619; dt=27 мкс"},
	}
	for _, tt := range tests {
		if got := attrsText(eventAttrs(&tt.ev)); got != tt.want {
			t.Errorf("%s: %q, ожидается %q", tt.ev.Code, got, tt.want)
		}
	}
}
