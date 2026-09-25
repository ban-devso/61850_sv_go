package analysis

import (
	"encoding/json"
	"testing"
	"time"
)

// evTS — 2022-11-01 12:00:01.123456 UTC в нс.
var evTS = time.Date(2022, 11, 1, 12, 0, 1, 123456789, time.UTC).UnixNano()

func TestEventMessage(t *testing.T) {
	ev := func(code Code, f func(*Event)) Event {
		e := Event{Code: code, Severity: code.DefaultSeverity(), StartTS: evTS, EndTS: evTS, Count: 1}
		if f != nil {
			f(&e)
		}
		return e
	}
	tests := []struct {
		name string
		ev   Event
		want string
	}{
		{
			"SV_LENGTH_BAD", ev(CodeSVLengthBad, func(e *Event) { e.Before, e.After = 300, 290 }),
			"неверное поле Length SV: 300 при 290 байт после EtherType",
		},
		{
			"SV_LENGTH_BAD без длины кадра", ev(CodeSVLengthBad, func(e *Event) { e.Before = 5 }),
			"неверное поле Length SV: 5",
		},
		{
			"ASDU_FIELD_SIZE", ev(CodeASDUFieldSize, func(e *Event) { e.Before, e.After = 0x82, 3 }),
			"неверный размер поля smpCnt (0x82): 3 байта, ожидается 2",
		},
		{
			"ASDU_FIELD_SIZE неизвестный тег", ev(CodeASDUFieldSize, func(e *Event) { e.Before, e.After = 0x8A, 5 }),
			"неверный размер поля ASDU 0x8A: 5 байт",
		},
		{"ASDU_FIELD_SIZE без тега", ev(CodeASDUFieldSize, nil), "неверный размер поля ASDU"},
		{
			"NOASDU_MISMATCH в кадре", ev(CodeNoASDUMismatch, func(e *Event) { e.Before, e.After = 2, 1 }),
			"noASDU 2 в заголовке, ASDU в кадре 1",
		},
		{"NOASDU_MISMATCH смена", ev(CodeNoASDUMismatch, func(e *Event) {
			e.Before, e.After, e.Flags = 1, 2, FlagNoASDUChange
		}), "смена noASDU в потоке 1 → 2"},
		{
			"SMPCNT_RANGE", ev(CodeSmpCntRange, func(e *Event) { e.Before, e.After = 4000, 4005 }),
			"smpCnt 4005 вне диапазона 0…3999",
		},
		{
			"SMPCNT_RANGE без частоты", ev(CodeSmpCntRange, func(e *Event) { e.After = 4005 }),
			"smpCnt 4005 вне диапазона",
		},
		{"SMPCNT_GAP", ev(CodeSmpCntGap, func(e *Event) {
			e.Before, e.After, e.LostByCnt, e.LostByTime, e.Dt = 153, 162, 8, 9, 2500*int64(time.Microsecond)
		}), "разрыв smpCnt 153 → 162: потеряно 8 отсчётов (по времени ≈ 9), dt 2,5 мс"},
		{
			"SMPCNT_BACK", ev(CodeSmpCntBack, func(e *Event) { e.Before, e.After = 3000, 100 }),
			"smpCnt назад 3000 → 100",
		},
		{"SMPCNT_BACK перезапуск", ev(CodeSmpCntBack, func(e *Event) {
			e.Before, e.After, e.Flags = 1234, 0, FlagRestart
		}), "перезапуск MU: smpCnt 1234 → 0"},
		{"SMPCNT_BACK с φ", ev(CodeSmpCntBack, func(e *Event) {
			e.Before, e.After = 3000, 100
			e.PhaseBefore, e.PhaseAfter, e.HasPhase = 880_000, 25_880_000, true
		}), "smpCnt назад 3000 → 100, φ 880 мкс → 25,9 мс"},
		{"DUPLICATE", ev(CodeDuplicate, func(e *Event) {
			e.Before, e.After, e.Dt = 3619, 3619, 27*int64(time.Microsecond)
		}), "дубль smpCnt 3619, dt 27 мкс"},
		{"STREAM_LOST", ev(CodeStreamLost, func(e *Event) {
			e.Before, e.After, e.LostByTime, e.Dt = 100, 150, 49, 12500*int64(time.Microsecond)
		}), "потеря потока на 12,5 мс: smpCnt 100 → 150, потеряно ≈ 49 отсчётов"},
		{"STREAM_LOST с SeqNr", ev(CodeStreamLost, func(e *Event) {
			e.Before, e.After, e.LostByTime, e.Dt, e.SeqGap = 100, 150, 49, 12500*int64(time.Microsecond), 49
		}), "потеря потока на 12,5 мс: smpCnt 100 → 150, разрыв PRP SeqNr 49, потеряно ≈ 49 отсчётов"},
		{"WHOLE_SECOND_SKIP", ev(CodeWholeSecondSkip, func(e *Event) {
			e.Before, e.After, e.LostByTime, e.Seconds, e.Dt = 3996, 0, 4000, 1, 1000448*int64(time.Microsecond)
		}), "пропуск 1 с: пауза 1000,4 мс, smpCnt 3996 → 0, потеряно ≈ 4000 отсчётов"},
		{"PUBLISHER_PAUSE", ev(CodePublisherPause, func(e *Event) {
			e.Before, e.After, e.LostByTime, e.SeqGap, e.Dt = 3996, 0, 4000, 1, 1000448*int64(time.Microsecond)
		}), "пауза публикации 1000,4 мс: smpCnt 3996 → 0, разрыв PRP SeqNr 1, потеряно ≈ 4000 отсчётов"},
		{"CAPTURE_LOSS", ev(CodeCaptureLoss, func(e *Event) {
			e.Before, e.After, e.LostByTime, e.Dt = 153, 162, 8, 2250*int64(time.Microsecond)
		}), "потеря кадров при захвате: smpCnt 153 → 162, dt 2,3 мс, потеряно ≈ 8 отсчётов"},
		{"CAPTURE_LOSS артефакт старта", ev(CodeCaptureLoss, func(e *Event) {
			e.Before, e.After, e.LostByTime, e.Dt, e.Flags = 153, 162, 8, 2250*int64(time.Microsecond), FlagStartArtifact
		}), "потеря кадров при захвате: smpCnt 153 → 162, dt 2,3 мс, потеряно ≈ 8 отсчётов (артефакт старта захвата)"},
		{
			"CAPTURE_TIME_BACK", ev(CodeCaptureTimeBack, func(e *Event) { e.Dt = -1500 * int64(time.Microsecond) }),
			"метка времени кадра назад на 1,5 мс",
		},
		{
			"TIME_JITTER", ev(CodeTimeJitter, func(e *Event) { e.Dt = 2520 * int64(time.Microsecond) }),
			"нерегулярный интервал кадров: dt 2,5 мс",
		},
		{"TIME_JITTER окно: наименьший и наибольший dt", ev(CodeTimeJitter, func(e *Event) {
			e.Before, e.After, e.Dt, e.Count = 900_000, 1_400_000, 1_400_000, 20
			e.EndTS = e.StartTS + 4*int64(time.Second)
		}), "нерегулярный интервал кадров: dt 0,9…1,4 мс — 20 раз с 2022-11-01 12:00:01.123456 по 12:00:05.123456 UTC"},
		{"TIME_JITTER окно в мкс", ev(CodeTimeJitter, func(e *Event) {
			e.Before, e.After, e.Dt = 600_000, 900_000, 900_000
		}), "нерегулярный интервал кадров: dt 600…900 мкс"},
		{"PUBLISHER_PAUSE 2 → 0 с φ", ev(CodePublisherPause, func(e *Event) {
			e.Before, e.After, e.LostByCnt, e.LostByTime, e.Dt = 2, 0, -3, 4001, 1000500*int64(time.Microsecond)
			e.PhaseBefore, e.PhaseAfter, e.HasPhase = -120_000, 760_000, true
		}), "пауза публикации 1000,5 мс: smpCnt 2 → 0, потеряно ≈ 4001 отсчёт, φ −120 мкс → 760 мкс"},
		{"SYNC_CHANGE потеря", ev(CodeSyncChange, func(e *Event) {
			e.Before, e.After, e.Flags = 1, 0, FlagSyncLost
		}), "потеря синхронизации 1 → 0"},
		{"SYNC_CHANGE восстановление", ev(CodeSyncChange, func(e *Event) {
			e.Before, e.After, e.Flags = 0, 2, FlagSyncRestored
		}), "восстановление синхронизации 0 → 2"},
		{
			"SYNC_CHANGE без флага", ev(CodeSyncChange, func(e *Event) { e.Before, e.After = 2, 0 }),
			"потеря синхронизации 2 → 0",
		},
		{"SMPCNT0_PHASE размах E", ev(CodeSmpCnt0Phase, func(e *Event) {
			e.Stream.SvID = "AME7"
			e.Severity, e.Before, e.After, e.Dt = Error, -163_895_855, -128_839_096, -35_056_759
		}), "фаза smpCnt = 0: φ −163,9 мс, у группы −128,8 мс, расхождение −35,1 мс"},
		// dumps eth0_23_36_29 AMU9: φ 376,5 мкс, группа 881,5 мкс, d = −505 мкс.
		{"SMPCNT0_PHASE кратно периоду", ev(CodeSmpCnt0Phase, func(e *Event) {
			e.Stream.SvID = "AMU9"
			e.Before, e.After, e.Dt, e.Flags = 376_500, 881_500, -505_000, FlagSamplePeriodMultiple
		}), "фаза smpCnt = 0: φ 376,5 мкс, у группы 881,5 мкс, расхождение −505 мкс, " +
			"кратно периоду отсчёта (вероятен сдвиг smpCnt)"},
		{"SMPCNT0_PHASE раскол группы", ev(CodeSmpCnt0Phase, func(e *Event) {
			e.Severity, e.Before, e.After, e.Dt = Error, -128_839_096, -163_895_855, 35_056_759
		}), "две группы MU: φ −128,8 мс и −163,9 мс, расхождение 35,1 мс"},
		{"SMPCNT0_PHASE скачок", ev(CodeSmpCnt0Phase, func(e *Event) {
			e.Stream.SvID = "MU1"
			e.Before, e.After, e.Dt, e.Flags = 872_000, 1_900_000, 1_028_000, FlagPhaseJump
		}), "скачок фазы smpCnt = 0: φ 872 мкс → 1,9 мс, сдвиг +1,0 мс"},
		{"PRP_LAN_MISSING", ev(CodePRPLanMissing, func(e *Event) {
			e.Before, e.After, e.FrameLAN = 100, 100, LANA
		}), "отсчёт smpCnt 100 только в LAN A, нет в LAN B"},
		{"PRP_LAN_MISSING серия", ev(CodePRPLanMissing, func(e *Event) {
			e.Before, e.After, e.FrameLAN = 3998, 2, LANB
		}), "отсчёты smpCnt 3998…2 только в LAN B, нет в LAN A"},
		{
			"PRP_SEQ_GAP", ev(CodePRPSeqGap, func(e *Event) { e.Before, e.After, e.SeqGap = 970, 975, 4 }),
			"разрыв PRP SeqNr 970 → 975: пропущено 4 кадра",
		},
		{"интервал", ev(CodeDuplicate, func(e *Event) {
			e.Before, e.After, e.Dt, e.Count = 3619, 3620, 27*int64(time.Microsecond), 17
			e.EndTS = time.Date(2022, 11, 1, 12, 0, 5, 456789000, time.UTC).UnixNano()
		}), "дубль smpCnt 3619, dt 27 мкс — 17 раз с 2022-11-01 12:00:01.123456 по 12:00:05.456789 UTC"},
		{"интервал через сутки", ev(CodeSmpCntRange, func(e *Event) {
			e.Before, e.After, e.Count = 4000, 4005, 2
			e.EndTS = time.Date(2022, 11, 2, 0, 0, 0, 0, time.UTC).UnixNano()
		}), "smpCnt 4005 вне диапазона 0…3999 — 2 раза с 2022-11-01 12:00:01.123456 по 2022-11-02 00:00:00.000000 UTC"},
		{"неизвестный код", Event{Code: 200, Count: 1}, "UNKNOWN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ev.Message(); got != tt.want {
				t.Errorf("Message()\n%q\nожидается\n%q", got, tt.want)
			}
		})
	}
}

// TestEventMessageAllCodes: у каждого кода P0 свой текст, а не имя кода.
func TestEventMessageAllCodes(t *testing.T) {
	for c := Code(1); c < numCodes; c++ {
		e := Event{Code: c, Count: 1}
		if msg := e.Message(); msg == "" || msg == c.String() {
			t.Errorf("%s: текст %q", c, msg)
		}
	}
}

func TestPlural(t *testing.T) {
	tests := []struct {
		n    int64
		want string
	}{
		{1, "отсчёт"},
		{2, "отсчёта"},
		{4, "отсчёта"},
		{5, "отсчётов"},
		{11, "отсчётов"},
		{12, "отсчётов"},
		{21, "отсчёт"},
		{22, "отсчёта"},
		{111, "отсчётов"},
		{0, "отсчётов"},
	}
	for _, tt := range tests {
		if got := plural(tt.n, "отсчёт", "отсчёта", "отсчётов"); got != tt.want {
			t.Errorf("plural(%d) = %q, ожидается %q", tt.n, got, tt.want)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		ns   int64
		want string
	}{
		{0, "0 мкс"},
		{400, "400 нс"},
		{27_000, "27 мкс"},
		{999_400, "999 мкс"},
		{2_500_000, "2,5 мс"},
		{1_000_448_000, "1000,4 мс"},
		{-1_500_000, "1,5 мс"},
		{12_345_678_901, "12,346 с"},
	}
	for _, tt := range tests {
		if got := FormatDuration(tt.ns); got != tt.want {
			t.Errorf("FormatDuration(%d) = %q, ожидается %q", tt.ns, got, tt.want)
		}
	}
}

func TestEventJSONNames(t *testing.T) {
	b, err := json.Marshal(struct {
		C Code
		S Severity
		F EventFlags
		N EventFlags
	}{CodePublisherPause, Error, FlagStartArtifact | FlagSamplePeriodMultiple, 0})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"C":"PUBLISHER_PAUSE","S":"E","F":["start_artifact","sample_period_multiple"],"N":[]}`
	if string(b) != want {
		t.Errorf("JSON %s, ожидается %s", b, want)
	}
	for c := Code(1); c < numCodes; c++ {
		got, ok := ParseCode(c.String())
		if !ok || got != c {
			t.Errorf("ParseCode(%s) = %v, %v", c, got, ok)
		}
	}
	if _, ok := ParseCode("NOPE"); ok {
		t.Error("ParseCode(NOPE) принят")
	}
}

// TestEventMessageIn: время интервала в тексте — в заданном поясе
// с обозначением пояса; Message — то же в UTC.
func TestEventMessageIn(t *testing.T) {
	msk, err := time.LoadLocation("Europe/Moscow")
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.FixedZone("", 5*3600+30*60)
	ev := Event{
		Code: CodeDuplicate, Severity: Error, Count: 17, Before: 3619, Dt: 27 * int64(time.Microsecond),
		StartTS: evTS, EndTS: time.Date(2022, 11, 1, 12, 0, 5, 456789000, time.UTC).UnixNano(),
	}
	// Через полночь в поясе, но не в UTC: конец — с датой.
	late := ev
	late.StartTS = time.Date(2022, 11, 1, 20, 59, 59, 0, time.UTC).UnixNano()
	late.EndTS = time.Date(2022, 11, 1, 21, 0, 1, 0, time.UTC).UnixNano()
	one := ev
	one.Count = 1
	const text = "дубль smpCnt 3619, dt 27 мкс"
	tests := []struct {
		name string
		ev   Event
		loc  *time.Location
		want string
	}{
		{"UTC", ev, time.UTC, text + " — 17 раз с 2022-11-01 12:00:01.123456 по 12:00:05.456789 UTC"},
		{"nil — UTC", ev, nil, text + " — 17 раз с 2022-11-01 12:00:01.123456 по 12:00:05.456789 UTC"},
		{"МСК", ev, msk, text + " — 17 раз с 2022-11-01 15:00:01.123456 по 15:00:05.456789 MSK"},
		{"смещение без имени", ev, fixed, text + " — 17 раз с 2022-11-01 17:30:01.123456 по 17:30:05.456789 +05:30"},
		{
			"полночь в поясе", late, msk,
			text + " — 17 раз с 2022-11-01 23:59:59.000000 по 2022-11-02 00:00:01.000000 MSK",
		},
		{"одно событие", one, msk, text},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ev.MessageIn(tt.loc); got != tt.want {
				t.Errorf("MessageIn()\n%q\nожидается\n%q", got, tt.want)
			}
		})
	}
	if ev.Message() != ev.MessageIn(time.UTC) {
		t.Errorf("Message() %q ≠ MessageIn(UTC)", ev.Message())
	}
}

func TestFormatTimeIn(t *testing.T) {
	msk, err := time.LoadLocation("Europe/Moscow")
	if err != nil {
		t.Fatal(err)
	}
	// Пауза AMU9, кадр 50107 [05, 11.3]: 2022-11-01 01:48:24,000363 МСК.
	ts := time.Date(2022, 10, 31, 22, 48, 24, 363123, time.UTC).UnixNano()
	tests := []struct {
		loc        *time.Location
		want, zone string
	}{
		{time.UTC, "2022-10-31 22:48:24.000363", "UTC"},
		{nil, "2022-10-31 22:48:24.000363", "UTC"},
		{msk, "2022-11-01 01:48:24.000363", "MSK"},
		{time.FixedZone("", -3*3600), "2022-10-31 19:48:24.000363", "-03:00"},
		{time.FixedZone("+03", 3*3600), "2022-11-01 01:48:24.000363", "+03:00"},
	}
	for _, tt := range tests {
		if got := FormatTimeIn(ts, tt.loc); got != tt.want {
			t.Errorf("FormatTimeIn(%v) = %q, ожидается %q", tt.loc, got, tt.want)
		}
		if got := ZoneLabel(ts, tt.loc); got != tt.zone {
			t.Errorf("ZoneLabel(%v) = %q, ожидается %q", tt.loc, got, tt.zone)
		}
	}
	if FormatTime(ts) != FormatTimeIn(ts, time.UTC) {
		t.Error("FormatTime ≠ FormatTimeIn(UTC)")
	}
}
