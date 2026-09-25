package analysis

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// Матрица синтетических дефектов [PLAN, приёмка этапа 2, п. 1]: одна таблица
// «дефект → ожидаемые события». Ожидания выведены из правил [02, 3.4]
// и [PLAN, уточнения правил], а не из поведения кода. Каждая строка
// проверяет весь результат (все группы): ровно эти коды (wantCodes), каждое
// событие совпадает ровно с одной ожидаемой записью (код, источник, поток),
// у записи — ровно n событий с заданной серьёзностью, флагами и атрибутами.

// mxEv — ожидаемые события одного вида.
type mxEv struct {
	code Code
	src  Source
	svID string // "" — любой поток
	sev  Severity
	// flags — флаги каждого события.
	flags EventFlags
	n     int    // событий этого вида
	count uint32 // Count каждого события; 0 — не проверяется
	// gap — LostByCnt, LostByTime, Seconds, SeqGap; nil — не проверяются;
	// SeqGap < 0 — не проверяется.
	gap *[4]int64
}

// ev — одно событие кода c в источнике src с серьёзностью по умолчанию.
func ev(c Code, src Source) mxEv {
	return mxEv{code: c, src: src, sev: c.DefaultSeverity(), n: 1}
}

func (w mxEv) id(svID string) mxEv            { w.svID = svID; return w }
func (w mxEv) err() mxEv                      { w.sev = Error; return w }
func (w mxEv) fl(f EventFlags) mxEv           { w.flags = f; return w }
func (w mxEv) times(n int) mxEv               { w.n = n; return w }
func (w mxEv) cnt(c uint32) mxEv              { w.count = c; return w }
func (w mxEv) lost(c, t, sec, seq int64) mxEv { w.gap = &[4]int64{c, t, sec, seq}; return w }

// mxRow — строка матрицы.
type mxRow struct {
	name  string
	names []string // имена файлов; nil — file0.pcap, …
	files [][]svtest.Packet
	want  []mxEv
	// check — дополнительные проверки (метрики).
	check func(t *testing.T, res *Result)
	// skip — противоречие правил: строка не проверяется, ожидание по
	// правилам сохранено.
	skip string
}

// Варианты источников одного захвата с дублированием PRP [05, 11.1].
type mxView uint8

const (
	vLRE     mxView = iota // prp0: выход LRE без RCT
	vEth0                  // eth0: только LAN A
	vPair                  // eth0 + eth1 (Merger)
	vTriple                // eth0 + eth1 + prp0
	vOneFile               // обе LAN в одном файле
)

// Источники вариантов.
var (
	sFile = Source{0, LANNone} // единственный файл без RCT (vLRE)
	sEth0 = Source{0, LANA}    // eth0 и LAN A файла vOneFile
	sEth1 = Source{1, LANB}    // eth1 (vPair, vTriple)
	sOneB = Source{0, LANB}    // LAN B файла vOneFile
	sPrp0 = Source{2, LANNone} // prp0 в vTriple
	sComb = Source{CombinedFile, LANAB}
)

// mxStream — поток AMU1 захвата с дублированием PRP: 4000/1, 3 с, smpSynch 1,
// VLAN VID 2 (priority testPriority), как на реальных дампах.
func mxStream() svtest.StreamConfig {
	c := svtest.StreamLE("AMU1", 12000)
	c.VLANs = []svtest.VLAN{{Priority: testPriority, VID: 2}}
	return c
}

// mxView раскладывает кадры с обеими LAN на файлы варианта v.
func mxFiles(v mxView, pkts []svtest.Packet) ([]string, [][]svtest.Packet) {
	eth0, eth1, prp0 := svtest.SplitPRP(pkts)
	switch v {
	case vLRE:
		return []string{"prp0"}, [][]svtest.Packet{prp0}
	case vEth0:
		return []string{"eth0"}, [][]svtest.Packet{eth0}
	case vPair:
		return []string{"eth0", "eth1"}, [][]svtest.Packet{eth0, eth1}
	case vTriple:
		return []string{"eth0", "eth1", "prp0"}, [][]svtest.Packet{eth0, eth1, prp0}
	default:
		return []string{"file0.pcap"}, [][]svtest.Packet{pkts}
	}
}

// prpRow — строка по потоку c с дефектами defs в варианте v.
func prpRow(name string, v mxView, c svtest.StreamConfig, defs []svtest.Defect, want ...mxEv) mxRow {
	names, files := mxFiles(v, svtest.Generate(c, defs...))
	return mxRow{name: name, names: names, files: files, want: want}
}

// oneFile — строка из одного файла.
func oneFile(name string, pkts []svtest.Packet, want ...mxEv) mxRow {
	return mxRow{name: name, files: [][]svtest.Packet{pkts}, want: want}
}

func defs(d ...svtest.Defect) []svtest.Defect { return d }

func mxLoss(n int, lan uint8) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectLoss, At: 6000, N: n, Lan: lan}
}

func mxPause(d time.Duration) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectPause, At: 6000, Dur: d}
}

func mxShift(d time.Duration) svtest.Defect {
	return svtest.Defect{Kind: svtest.DefectPhaseShift, At: 6000, Dur: d}
}

// mxMulti — n потоков alignedStream в одном файле (smpSynch 0: φ не
// сравнивается); rct — потоки в LAN A с RCT (файл eth0); drop — потеря
// захвата 2 мс с момента at от начала у всех потоков (at < 0 — нет);
// defects[i] — дефекты потока i.
func mxMulti(n int, rct bool, at time.Duration, defects map[int][]svtest.Defect) []svtest.Packet {
	streams := make([][]svtest.Packet, n)
	for i := range streams {
		c := alignedStream(i, alignedFrames, 0)
		if rct {
			c.PRP = &svtest.PRPConfig{Lans: []uint8{svtest.LanA}, SeqStart: uint16(1000 * i)} //nolint:gosec // мало
		}
		streams[i] = svtest.Generate(c, defects[i]...)
	}
	pkts := svtest.Mix(streams...)
	if at >= 0 {
		pkts = svtest.DropWindow(pkts, svtest.Epoch+at.Nanoseconds(), 2*time.Millisecond)
	}
	return pkts
}

// mxLate — 10 потоков в одном файле: AMU1–AMU4 идут с начала, AMU5–AMU10
// начинают через 0,9 с (на границе секунды, как на дампах [PLAN, уточнения
// п. 10]); потеря захвата 2 мс на 0,5 с — у всех 4 идущих потоков.
func mxLate() []svtest.Packet {
	streams := make([][]svtest.Packet, 10)
	for i := range streams {
		start := time.Duration(0)
		if i >= 4 {
			start = 900 * time.Millisecond
		}
		streams[i] = svtest.Generate(alignedStream(i, alignedFrames, start))
	}
	return svtest.DropWindow(svtest.Mix(streams...), svtest.Epoch+(500*time.Millisecond).Nanoseconds(),
		2*time.Millisecond)
}

// mxMatrix — строки матрицы.
func mxMatrix() []mxRow {
	c := mxStream()
	var rows []mxRow

	// --- Чистые захваты: событий нет.
	multi := make([][]svtest.Packet, 0, 10)
	for i := range 10 {
		m := leStream(fmt.Sprintf("AMU%d", i), svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, byte(i)}, 12000)
		m.StartSmpCnt = 397 * i
		m.Delay = 880 * time.Microsecond
		multi = append(multi, svtest.Generate(m))
	}
	jit := rateStream(4000, 1, 0, 12000)
	jit.Jitter, jit.Seed = 100*time.Microsecond, 5
	rows = append(rows,
		oneFile("чистый: 4000/1 без RCT", svtest.Generate(rateStream(4000, 1, 0, 12000))),
		oneFile("чистый: 4800/2", svtest.Generate(rateStream(4800, 2, 0, 7200))),
		oneFile("чистый: 12800/8", svtest.Generate(rateStream(12800, 8, 0, 4800))),
		oneFile("чистый: 14400/6", svtest.Generate(rateStream(14400, 6, 0, 7200))),
		oneFile("чистый: 1000/1", svtest.Generate(rateStream(1000, 1, 0, 3000))),
		prpRow("чистый: prp0", vLRE, c, nil),
		prpRow("чистый: eth0", vEth0, c, nil),
		prpRow("чистый: eth0 + eth1", vPair, c, nil),
		prpRow("чистый: eth0 + eth1 + prp0", vTriple, c, nil),
		prpRow("чистый: обе LAN в одном файле", vOneFile, c, nil),
		oneFile("чистый: 10 потоков в файле", svtest.Mix(multi...)),
		oneFile("чистый: два svID одного MAC в eth0", renumberSeq(svtest.Mix(
			svtest.Generate(ethStream("AME7", macA, 12000)),
			svtest.Generate(ethStream("AME8", macA, 12000)),
		), 100)),
		oneFile("чистый: джиттер ±100 мкс ниже порога", svtest.Generate(jit)),
	)

	// --- Потеря кадров в сети [02, 3.4 SMPCNT_GAP, STREAM_LOST, PRP_SEQ_GAP].
	// Потеря 1 и 3 кадров — dt ≤ 5·Δt, только счётчик: SMPCNT_GAP; 10
	// кадров — dt > 5·Δt: STREAM_LOST (SeqNr разорван на 10, не
	// PUBLISHER_PAUSE). Разрыв SeqNr в LAN с RCT — атрибут события разрыва,
	// не PRP_SEQ_GAP; объединённый поток A+B событий разрывов не даёт, потеря
	// в одной LAN — PRP_LAN_MISSING [PLAN, уточнения п. 8], [02, 3.2].
	rows = append(rows,
		prpRow("потеря 1 кадра: prp0", vLRE, c, defs(mxLoss(1, 0)),
			ev(CodeSmpCntGap, sFile).lost(1, 1, 0, 0)),
		prpRow("потеря 3 кадров: prp0", vLRE, c, defs(mxLoss(3, 0)),
			ev(CodeSmpCntGap, sFile).lost(3, 3, 0, 0)),
		prpRow("потеря 10 кадров: prp0", vLRE, c, defs(mxLoss(10, 0)),
			ev(CodeStreamLost, sFile).lost(10, 10, 0, 0)),
		prpRow("потеря 1 кадра: eth0", vEth0, c, defs(mxLoss(1, 0)),
			ev(CodeSmpCntGap, sEth0).lost(1, 1, 0, 1)),
		prpRow("потеря 10 кадров: eth0", vEth0, c, defs(mxLoss(10, 0)),
			ev(CodeStreamLost, sEth0).lost(10, 10, 0, 10)),
		prpRow("потеря 3 кадров в обеих LAN: eth0 + eth1", vPair, c, defs(mxLoss(3, 0)),
			ev(CodeSmpCntGap, sEth0).lost(3, 3, 0, 3), ev(CodeSmpCntGap, sEth1).lost(3, 3, 0, 3)),
		prpRow("потеря 10 кадров в обеих LAN: eth0 + eth1 + prp0", vTriple, c,
			defs(mxLoss(10, 0)),
			ev(CodeStreamLost, sEth0).lost(10, 10, 0, 10), ev(CodeStreamLost, sEth1).lost(10, 10, 0, 10),
			ev(CodeStreamLost, sPrp0).lost(10, 10, 0, 0)),
		prpRow("потеря 10 кадров в LAN A: eth0 + eth1", vPair, c,
			defs(mxLoss(10, svtest.LanA)),
			ev(CodeStreamLost, sEth0).lost(10, 10, 0, 10), ev(CodePRPLanMissing, sComb)),
		prpRow("потеря 10 кадров в LAN A: eth0 + eth1 + prp0", vTriple, c,
			defs(mxLoss(10, svtest.LanA)),
			ev(CodeStreamLost, sEth0).lost(10, 10, 0, 10), ev(CodePRPLanMissing, sComb)),
		prpRow("потеря 1 кадра в LAN B: eth0 + eth1 + prp0", vTriple, c,
			defs(mxLoss(1, svtest.LanB)),
			ev(CodeSmpCntGap, sEth1).lost(1, 1, 0, 1), ev(CodePRPLanMissing, sComb)),
		prpRow("потеря 3 кадров в LAN A: обе LAN в одном файле", vOneFile, c,
			defs(mxLoss(3, svtest.LanA)),
			ev(CodeSmpCntGap, sEth0).lost(3, 3, 0, 3), ev(CodePRPLanMissing, sComb)),
	)

	// --- Пауза публикации при непрерывном smpCnt [PLAN, уточнения п. 1]:
	// в LAN с RCT (SeqNr непрерывен) — PUBLISHER_PAUSE, без RCT — целые
	// секунды WHOLE_SECOND_SKIP, иначе STREAM_LOST (smpCnt идёт по времени).
	// Объединённый поток A+B событий разрывов не даёт [PLAN, уточнения п. 8].
	rows = append(rows,
		prpRow("пауза 1 с: prp0", vLRE, c, defs(mxPause(time.Second)),
			ev(CodeWholeSecondSkip, sFile).lost(0, 4000, 1, 0)),
		prpRow("пауза 1 с: eth0", vEth0, c, defs(mxPause(time.Second)),
			ev(CodePublisherPause, sEth0).lost(0, 4000, 1, 0)),
		prpRow("пауза 1 с: eth0 + eth1 + prp0", vTriple, c, defs(mxPause(time.Second)),
			ev(CodePublisherPause, sEth0).lost(0, 4000, 1, 0),
			ev(CodePublisherPause, sEth1).lost(0, 4000, 1, 0),
			ev(CodeWholeSecondSkip, sPrp0).lost(0, 4000, 1, 0)),
		prpRow("пауза 1 с: обе LAN в одном файле", vOneFile, c, defs(mxPause(time.Second)),
			ev(CodePublisherPause, sEth0).lost(0, 4000, 1, 0),
			ev(CodePublisherPause, sOneB).lost(0, 4000, 1, 0)),
		prpRow("пауза 2 с: prp0", vLRE, c, defs(mxPause(2*time.Second)),
			ev(CodeWholeSecondSkip, sFile).lost(0, 8000, 2, 0)),
		prpRow("пауза 2 с: eth0 + eth1", vPair, c, defs(mxPause(2*time.Second)),
			ev(CodePublisherPause, sEth0).lost(0, 8000, 2, 0),
			ev(CodePublisherPause, sEth1).lost(0, 8000, 2, 0)),
		prpRow("пауза 0,4 с: prp0", vLRE, c, defs(mxPause(400*time.Millisecond)),
			ev(CodeStreamLost, sFile).lost(1600, 1600, 0, 0)),
		prpRow("пауза 0,4 с: eth0 + eth1 + prp0", vTriple, c,
			defs(mxPause(400*time.Millisecond)),
			ev(CodePublisherPause, sEth0).lost(1600, 1600, 0, 0),
			ev(CodePublisherPause, sEth1).lost(1600, 1600, 0, 0),
			ev(CodeStreamLost, sPrp0).lost(1600, 1600, 0, 0)),
	)

	// --- Дубль [02, 3.4 DUPLICATE]: в LAN — DUPLICATE, в выходе LRE (prp0)
	// — утечка дубля через LRE, только PRP_DUP_LEAK (W) [PLAN, уточнения
	// п. 17]; в объединённом потоке дубли удаляет дедупликация [02, 3.2].
	dupA := svtest.Defect{Kind: svtest.DefectDuplicate, At: 6000, Lan: svtest.LanA}
	dupAll := svtest.Defect{Kind: svtest.DefectDuplicate, At: 6000}
	skew := mxStream()
	skew.PRP.LanSkew = 10 * time.Microsecond
	rows = append(rows,
		prpRow("дубль: eth0", vEth0, c, defs(dupA), ev(CodeDuplicate, sEth0).cnt(1)),
		prpRow("дубль в LAN A через LRE: prp0", vLRE, c, defs(dupA), ev(CodePRPDupLeak, sFile).cnt(1)),
		prpRow("дубль в LAN A: eth0 + eth1 + prp0", vTriple, c, defs(dupA),
			ev(CodeDuplicate, sEth0), ev(CodePRPDupLeak, sPrp0)),
		prpRow("дубль в обеих LAN: eth0 + eth1", vPair, skew, defs(dupAll),
			ev(CodeDuplicate, sEth0), ev(CodeDuplicate, sEth1)),
		prpRow("дубль в обеих LAN: обе LAN в одном файле", vOneFile, skew, defs(dupAll),
			ev(CodeDuplicate, sEth0), ev(CodeDuplicate, sOneB)),
	)

	// --- Перестановка кадров x, x+1: smpCnt x−1, x+1, x, x+2 — шаг +2
	// (SMPCNT_GAP), шаг −1 (SMPCNT_BACK), шаг +2 (SMPCNT_GAP) [02, 3.4];
	// разрыв SeqNr закрыт опоздавшим кадром — не PRP_SEQ_GAP.
	reorder := svtest.Defect{Kind: svtest.DefectReorder, At: 6000}
	rows = append(rows,
		prpRow("перестановка: prp0", vLRE, c, defs(reorder),
			ev(CodeSmpCntGap, sFile).times(2), ev(CodeSmpCntBack, sFile)),
		prpRow("перестановка: eth0", vEth0, c, defs(reorder),
			ev(CodeSmpCntGap, sEth0).times(2), ev(CodeSmpCntBack, sEth0)),
	)

	// --- Шаг smpCnt назад и перезапуск MU [02, 3.4 SMPCNT_BACK]. При
	// smpSynch ≠ 0 сдвиг smpCnt сдвигает φ потока, но шаг назад — одно
	// событие: SMPCNT_BACK делит участок φ, φ до и после — его атрибуты,
	// отдельного скачка SMPCNT0_PHASE нет [PLAN, уточнения п. 11].
	// Объединённый поток A+B событий не даёт [PLAN, уточнения п. 8].
	back100 := svtest.Defect{Kind: svtest.DefectSmpCntBack, At: 6000, N: 100}
	restart := svtest.Defect{Kind: svtest.DefectSmpCntBack, At: 5000, Value: 0}
	// Шаг на 100 отсчётов при 4000 Гц сдвигает φ на +25 мс, перезапуск
	// 999 → 0 вместо 1000 — на +250 мс.
	backRow := func(name string, v mxView, d svtest.Defect, shift time.Duration, want ...mxEv) mxRow {
		r := prpRow(name, v, c, defs(d), want...)
		r.check = func(t *testing.T, res *Result) { checkBackPhase(t, res, shift) }
		return r
	}
	rows = append(rows,
		backRow("шаг назад на 100: prp0", vLRE, back100, 25*time.Millisecond,
			ev(CodeSmpCntBack, sFile).fl(0)),
		backRow("шаг назад на 100: eth0 + eth1", vPair, back100, 25*time.Millisecond,
			ev(CodeSmpCntBack, sEth0), ev(CodeSmpCntBack, sEth1)),
		backRow("перезапуск MU 999 → 0: prp0", vLRE, restart, 250*time.Millisecond,
			ev(CodeSmpCntBack, sFile).fl(FlagRestart)),
		backRow("перезапуск MU 999 → 0: eth0", vEth0, restart, 250*time.Millisecond,
			ev(CodeSmpCntBack, sEth0).fl(FlagRestart)),
	)

	// --- smpSynch [02, 3.4 SYNC_CHANGE]: в каждой LAN и prp0, не
	// в объединённом потоке.
	synch := func(v int) svtest.Defect { return svtest.Defect{Kind: svtest.DefectSmpSynch, At: 6000, Value: v} }
	unsync := mxStream()
	unsync.SmpSynch = 0
	rows = append(rows,
		prpRow("smpSynch 1 → 0: prp0", vLRE, c, defs(synch(0)),
			ev(CodeSyncChange, sFile).fl(FlagSyncLost)),
		prpRow("smpSynch 1 → 0: eth0 + eth1 + prp0", vTriple, c, defs(synch(0)),
			ev(CodeSyncChange, sEth0).fl(FlagSyncLost), ev(CodeSyncChange, sEth1).fl(FlagSyncLost),
			ev(CodeSyncChange, sPrp0).fl(FlagSyncLost)),
		prpRow("smpSynch 0 → 1: prp0", vLRE, unsync, defs(synch(1)),
			ev(CodeSyncChange, sFile).fl(FlagSyncRestored)),
		prpRow("smpSynch 0 → 1: eth0", vEth0, unsync, defs(synch(1)),
			ev(CodeSyncChange, sEth0).fl(FlagSyncRestored)),
		prpRow("smpSynch 1 → 2: prp0", vLRE, c, defs(synch(2)),
			ev(CodeSyncChange, sFile).fl(0)),
	)

	// --- confRev [02, 3.4 CONFREV_CHANGE]: в каждой LAN и prp0, не
	// в объединённом потоке; confRev первого и последнего ASDU — в метриках.
	confRev := svtest.Defect{Kind: svtest.DefectConfRev, At: 6000, Value: 7}
	confCheck := func(t *testing.T, res *Result) {
		for i := range res.Streams {
			if m := &res.Streams[i]; m.Counter.ConfRevFirst != 1 || m.Counter.ConfRevLast != 7 {
				t.Errorf("%+v: confRev %d → %d, ожидается 1 → 7", m.Source, m.Counter.ConfRevFirst, m.Counter.ConfRevLast)
			}
		}
	}
	r := prpRow("confRev 1 → 7: prp0", vLRE, c, defs(confRev), ev(CodeConfRevChange, sFile))
	r.check = confCheck
	rows = append(rows, r)
	r = prpRow("confRev 1 → 7: eth0 + eth1 + prp0", vTriple, c, defs(confRev),
		ev(CodeConfRevChange, sEth0), ev(CodeConfRevChange, sEth1), ev(CodeConfRevChange, sPrp0))
	r.check = confCheck
	rows = append(rows, r)

	// --- Метка времени назад [02, 3.4 CAPTURE_TIME_BACK]: событие уровня
	// файла (источник — файл без LAN), одно на файл; отрицательный
	// и следующий за ним завышенный dt другими детекторами не используются.
	tb := svtest.Defect{Kind: svtest.DefectTimeBack, At: 6000, Dur: time.Millisecond}
	rows = append(rows,
		prpRow("метка назад 1 мс: prp0", vLRE, c, defs(tb), ev(CodeCaptureTimeBack, sFile)),
		prpRow("метка назад 1 мс: eth0", vEth0, c, defs(tb), ev(CodeCaptureTimeBack, sFile)),
		prpRow("метка назад 1 мс: eth0 + eth1", vPair, c, defs(tb),
			ev(CodeCaptureTimeBack, sFile), ev(CodeCaptureTimeBack, Source{1, LANNone})),
		prpRow("метка назад 1 мс: обе LAN в одном файле", vOneFile, c, defs(tb),
			ev(CodeCaptureTimeBack, sFile)),
	)

	// --- Сдвиг задержки MU (φ) с кадра 6000 [02, 3.4 SMPCNT0_PHASE,
	// TIME_JITTER], [PLAN, уточнения п. 7]. Малый (200 мкс): dt 450 мкс
	// ниже порога джиттера, скачок φ < 1 мс — событий нет. 1,3 мс: dt
	// 1,55 мс > 5·Δt при непрерывном smpCnt — без RCT задержка кадра
	// (TIME_JITTER, не разрыв) и скачок φ 1,3 мс внутри участка, не кратный
	// периоду (5,2 периода); в eth0 SeqNr непрерывен — PUBLISHER_PAUSE, φ до
	// и после — атрибуты паузы, отдельного скачка φ нет [PLAN, уточнения
	// п. 6]. 1,5 мс = 6 периодов — скачок с кратностью.
	rows = append(rows,
		prpRow("сдвиг φ +200 мкс: prp0", vLRE, c, defs(mxShift(200*time.Microsecond))),
		prpRow("сдвиг φ +1,3 мс: prp0", vLRE, c, defs(mxShift(1300*time.Microsecond)),
			ev(CodeTimeJitter, sFile).cnt(1), ev(CodeSmpCnt0Phase, sFile).fl(FlagPhaseJump)),
		prpRow("сдвиг φ +1,3 мс: eth0", vEth0, c, defs(mxShift(1300*time.Microsecond)),
			ev(CodePublisherPause, sEth0).lost(0, 5, 0, 0)),
		prpRow("сдвиг φ +1,5 мс (6 периодов): prp0", vLRE, c, defs(mxShift(1500*time.Microsecond)),
			ev(CodeTimeJitter, sFile).cnt(1),
			ev(CodeSmpCnt0Phase, sFile).fl(FlagPhaseJump|FlagSamplePeriodMultiple)),
	)

	// --- Потери захвата [02, 3.4 CAPTURE_LOSS], [05, 11.4]: разрыв у ≥ 50 %
	// активных потоков файла в окне 1 мс [PLAN, уточнения п. 10]; в первые
	// 50 мс — артефакт старта, в том числе одиночный разрыв [PLAN, уточнения
	// п. 9]. Разрыв SeqNr в eth0 — атрибут события, не PRP_SEQ_GAP [PLAN,
	// уточнения п. 8].
	loss3 := map[int][]svtest.Defect{3: {{Kind: svtest.DefectLoss, At: 6000, N: 8}}}
	early3 := map[int][]svtest.Defect{3: {{Kind: svtest.DefectLoss, At: 80, N: 8}}}
	startFl := FlagStartArtifact
	rows = append(rows,
		oneFile("потеря захвата 2 мс в первые 50 мс у 10 потоков", mxMulti(10, false, 20*time.Millisecond, nil),
			ev(CodeCaptureLoss, sFile).fl(startFl).times(10).lost(8, 8, 0, 0)),
		oneFile("потеря захвата 2 мс на 1,5 с у 10 потоков", mxMulti(10, false, 1500*time.Millisecond, nil),
			ev(CodeCaptureLoss, sFile).times(10).lost(8, 8, 0, 0)),
		mxRow{
			name: "потеря захвата в первые 50 мс: eth0, 10 потоков", names: []string{"eth0"},
			files: [][]svtest.Packet{mxMulti(10, true, 20*time.Millisecond, nil)},
			want:  []mxEv{ev(CodeCaptureLoss, sEth0).fl(startFl).times(10).lost(8, 8, 0, 8)},
		},
		mxRow{
			name: "потеря захвата на 1,5 с: eth0, 10 потоков", names: []string{"eth0"},
			files: [][]svtest.Packet{mxMulti(10, true, 1500*time.Millisecond, nil)},
			want:  []mxEv{ev(CodeCaptureLoss, sEth0).times(10).lost(8, 8, 0, 8)},
		},
		oneFile("потеря захвата 2 мс на 1,5 с у обоих потоков файла", mxMulti(2, false, 1500*time.Millisecond, nil),
			ev(CodeCaptureLoss, sFile).times(2).lost(8, 8, 0, 0)),
		oneFile("потеря у одного потока из 10", mxMulti(10, false, -1, loss3),
			ev(CodeStreamLost, sFile).id("AMU4").lost(8, 8, 0, 0)),
		oneFile("потеря у одного потока из 10 в первые 50 мс", mxMulti(10, false, -1, early3),
			ev(CodeCaptureLoss, sFile).id("AMU4").fl(startFl).lost(8, 8, 0, 0)),
		mxRow{
			name: "потеря в первые 50 мс: eth0, один поток", names: []string{"eth0"},
			files: [][]svtest.Packet{mxMulti(1, true, -1, map[int][]svtest.Defect{
				0: {{Kind: svtest.DefectLoss, At: 80, N: 8}},
			})},
			want: []mxEv{ev(CodeCaptureLoss, sEth0).fl(startFl).lost(8, 8, 0, 8)},
		},
		oneFile("потеря захвата 2 мс на 0,5 с: 4 потока идут, 6 начинают через 0,9 с", mxLate(),
			ev(CodeCaptureLoss, sFile).times(4).lost(8, 8, 0, 0)),
	)

	// --- Фаза φ между потоками [02, 3.4 SMPCNT0_PHASE], [PLAN, уточнения
	// п. 6]: две группы MU 5/3 на 35 мс — E у меньшей группы, симметричный
	// раскол 4/4 — одно событие E на файл; поток на ≥ 1 период от медианы —
	// W, кратность — только флаг (500 мкс = 2 периода при 4000 — с флагом,
	// 1 период + 40 мкс — без).
	rows = append(rows,
		oneFile("φ: две группы MU 871 и 836 мс (4800/2)", phaseFile(4800, 2,
			us(871_166.9), us(871_159.1), us(871_160.3), us(871_179.3), us(871_170.2),
			us(836_097.7), us(836_104.4), us(836_038.6)),
			ev(CodeSmpCnt0Phase, sFile).id("MU6").err().fl(0),
			ev(CodeSmpCnt0Phase, sFile).id("MU7").err().fl(0),
			ev(CodeSmpCnt0Phase, sFile).id("MU8").err().fl(0)),
		oneFile("φ: MU6 и MU9 на 500 мкс раньше (4000/1)", phaseFile(4000, 1,
			us(884), us(872), us(886), us(884), us(881), us(381), us(877), us(886), us(376), us(884)),
			ev(CodeSmpCnt0Phase, sFile).id("MU6").fl(FlagSamplePeriodMultiple),
			ev(CodeSmpCnt0Phase, sFile).id("MU9").fl(FlagSamplePeriodMultiple)),
		oneFile("φ: две группы MU 4/4 на 35 мс (4800/2)", phaseFile(4800, 2,
			us(871_166.9), us(871_159.1), us(871_160.3), us(871_179.3),
			us(836_097.7), us(836_104.4), us(836_038.6), us(836_045.5)),
			ev(CodeSmpCnt0Phase, sFile).err()),
		oneFile("φ: 1 период + 40 мкс — W без кратности", phaseFile(4000, 1,
			us(500), us(500), us(790)),
			ev(CodeSmpCnt0Phase, sFile).id("MU3").fl(0)),
	)

	// --- Задержка кадра без потерь по счётчику [PLAN, уточнения п. 7]:
	// до 10·Δt_frame — TIME_JITTER (1,3 мс при 4800/2, скачок φ 0,88 мс
	// ниже порога), дольше — STREAM_LOST (0,5 с: сдвиг φ — атрибут разрыва,
	// не отдельное событие [PLAN, уточнения п. 6]).
	const frameDt4800 = time.Second * 2 / 4800
	rows = append(rows,
		oneFile("задержка кадра 1,3 мс (4800/2)",
			svtest.Generate(rateStream(4800, 2, 0, 7200), svtest.Defect{
				Kind: svtest.DefectPhaseShift, At: 4000, Dur: 1300*time.Microsecond - frameDt4800,
			}),
			ev(CodeTimeJitter, sFile).cnt(1)),
		oneFile("задержка кадра 0,5 с (4000/1)",
			svtest.Generate(rateStream(4000, 1, 0, 12000), mxShift(500*time.Millisecond-250*time.Microsecond)),
			ev(CodeStreamLost, sFile).lost(0, 1999, 0, 0)),
	)

	// --- Формат [02, 3.1, 3.4]. Кадр с SV_LENGTH_BAD не разбирается,
	// ASDU с ASDU_FIELD_SIZE в статистику не попадает — у потока пропал
	// отсчёт: SMPCNT_GAP (ожидается prev + 1). NOASDU_MISMATCH — ASDU
	// разобран, разрыва нет.
	base := svtest.Generate(counterStream8k())
	gap1 := ev(CodeSmpCntGap, sFile).id("AMU1").lost(1, 1, 0, 0)
	rows = append(rows,
		oneFile("формат: Length < 8", replaceFrame(base, 6000, func(f *svtest.Frame) { f.Length = 3 }),
			ev(CodeSVLengthBad, sFile).id(""), gap1),
		oneFile("формат: Length за кадром", replaceFrame(base, 6000, func(f *svtest.Frame) { f.Length = 1000 }),
			ev(CodeSVLengthBad, sFile).id(""), gap1),
		oneFile("формат: confRev 2 байта", replaceFrame(base, 6000, func(f *svtest.Frame) {
			f.ASDUs[0].FieldSize = map[byte]int{0x83: 2}
		}), ev(CodeASDUFieldSize, sFile).id("AMU1"), gap1),
		oneFile("формат: noASDU 2 при одном ASDU", replaceFrame(base, 6000, func(f *svtest.Frame) { f.NoASDU = 2 }),
			ev(CodeNoASDUMismatch, sFile).id("AMU1")),
	)

	// --- smpCnt ≥ частоты при smpRate в кадре [02, 3.3, 3.4 SMPCNT_RANGE]:
	// smpRate 4000, счёт до 4799 — одно агрегированное событие.
	rows = append(rows, oneFile("smpCnt ≥ smpRate 4000 (счёт до 4799)",
		svtest.Generate(withSmpRate(rateStream(4800, 1, 0, 14400), 4000, nil)),
		ev(CodeSmpCntRange, sFile).cnt(3*800)))

	// --- Смена noASDU 1 → 2 в потоке [02, 3.4 NOASDU_MISMATCH].
	a := rateStream(4000, 1, 0, 6000)
	b := rateStream(4000, 2, 6000, 3000)
	rows = append(rows, oneFile("noASDU 1 → 2 в потоке",
		append(svtest.Generate(a), svtest.Generate(b)...),
		ev(CodeNoASDUMismatch, sFile).fl(FlagNoASDUChange)))

	// --- Датасет, quality и HSR [02, 3.1 п. 7–9, 3.4 P1] (dataset.go).
	hsr := svtest.Generate(hsrStream())
	for _, k := range []int{6000, 7000} {
		hsr = replaceFrame(hsr, k, func(f *svtest.Frame) { f.HSR = &svtest.HSR{LSDUSize: 10} })
	}
	rows = append(rows,
		oneFile("quality: test канала 4", svtest.Generate(counterStream8k(), qDefect(6000, 3, qTest)),
			ev(CodeQuality, sFile).id("AMU1")),
		oneFile("quality: invalid, затем questionable — интервал",
			svtest.Generate(counterStream8k(), qDefect(5000, 0, qInvalid), qDefect(6000, 0, qQuestionable)),
			ev(CodeQuality, sFile).id("AMU1").cnt(2)),
		mxRow{
			name:  "quality: derived — только метрики",
			files: [][]svtest.Packet{svtest.Generate(counterStream8k(), qDefect(6000, 3, qDerived))},
			check: func(t *testing.T, res *Result) {
				t.Helper()
				if d := mustStream(t, res, "AMU1", sFile).Dataset.Quality.Derived; !slices.Equal(d, []int{4}) {
					t.Errorf("derived %v", d)
				}
			},
		},
		prpRow("quality: test всех каналов, eth0 + eth1", vPair, mxStream(), defs(qDefect(6000, -1, qTest)),
			ev(CodeQuality, sEth0).id("AMU1").times(8), ev(CodeQuality, sEth1).id("AMU1").times(8)),
		oneFile("датасет: 8 → 4 канала без смены confRev",
			svtest.Generate(counterStream8k(), svtest.Defect{Kind: svtest.DefectChannels, At: 6000, Value: 4}),
			ev(CodeDatasetSizeChange, sFile).id("AMU1")),
		oneFile("HSR: неверный LSDUsize в двух кадрах", hsr, ev(CodeHSRLSDUBad, sFile).id("AMU1").cnt(2)),
	)

	rows = append(rows, identityRows(c)...)

	// --- PRP P1 [PLAN, уточнения п. 17, 19], [02, 3.4]: «чужая» LAN — только
	// в файле одной сети по имени интерфейса, LanId не A/B — всегда;
	// неверный LSDUsize — PRP_LSDU_BAD, не ошибка формата. Объединённый
	// поток A+B событий не даёт [PLAN, уточнения п. 8].
	wrong := svtest.StreamLE("AMU1", 1000)
	wrong.PRP = &svtest.PRPConfig{Lans: []uint8{0xC}}
	eth0, _, _ := svtest.SplitPRP(svtest.Generate(c))
	rows = append(rows,
		mxRow{
			name: "обе LAN в файле eth0", names: []string{"eth0"},
			files: [][]svtest.Packet{svtest.Generate(c)},
			want:  []mxEv{ev(CodePRPWrongLAN, sOneB).cnt(12000)},
		},
		oneFile("LanId 0xC", svtest.Generate(wrong), ev(CodePRPWrongLAN, Source{0, LANOther}).cnt(1000)),
		mxRow{
			name: "неверный LSDUsize: eth0", names: []string{"eth0"},
			files: [][]svtest.Packet{badLSDU(eth0, 6000)},
			want:  []mxEv{ev(CodePRPLSDUBad, sEth0).cnt(1)},
		},
	)

	// --- TIME_JITTER, общая причина [PLAN, этап 5]: задержка 600 мкс у ≥ 50 %
	// потоков файла (не меньше 3) в окне 10 мс — флаг у окон всех этих
	// потоков; у 2 потоков из 8 — без флага.
	rows = append(rows,
		oneFile("задержка захвата 600 мкс у 8 потоков", stall(mixAligned(8, nil), stallAt(1500)),
			ev(CodeTimeJitter, sFile).fl(FlagCommonCause).times(8).cnt(1)),
		oneFile("задержка 600 мкс у 2 потоков из 8", stall(mixAligned(8, nil), stallAt(1500), 3, 6),
			ev(CodeTimeJitter, sFile).times(2).cnt(1)),
	)

	return rows
}

// identityRows — строки группы «конфигурация и идентификация» [02, 3.2,
// 3.4 P1]: события в каждом источнике захвата, не в объединённом потоке;
// VLAN_PRIORITY — событие файла (источник без LAN).
func identityRows(c svtest.StreamConfig) []mxRow {
	sim := c
	sim.Template = &svtest.Frame{Simulate: true}
	noVLAN := c
	noVLAN.VLANs = nil
	prio6 := c
	prio6.VLANs = []svtest.VLAN{{Priority: 6, VID: 2}}
	appid := c
	appid.APPID = 0x8000
	unicast := c
	unicast.Dst = svtest.MAC{0x00, 0x0C, 0xCD, 0x04, 0x00, 0x01}
	goose := c
	goose.Dst = svtest.MAC{0x01, 0x0C, 0xCD, 0x01, 0x00, 0x01}
	reserved := svtest.Defect{Kind: svtest.DefectSmpSynch, At: 6000, Value: 3}

	twoMAC := mxStream()
	twoMAC.PRP, twoMAC.Src = nil, macB
	one := mxStream()
	one.PRP = nil

	gm := func(svID string, src svtest.MAC, id byte) []svtest.Packet {
		g := gmStream(svID, src, 2, 0x001B19FFFE000000|uint64(id))
		g.VLANs = one.VLANs
		return svtest.Generate(g)
	}
	return []mxRow{
		prpRow("Simulate во всех кадрах: eth0 + eth1 + prp0", vTriple, sim, nil,
			ev(CodeSimulation, sEth0), ev(CodeSimulation, sEth1), ev(CodeSimulation, sPrp0)),
		prpRow("smpSynch 1 → 3: prp0", vLRE, c, defs(reserved), ev(CodeSmpSynchReserved, sFile)),
		prpRow("smpSynch 1 → 3: eth0 + eth1", vPair, c, defs(reserved),
			ev(CodeSmpSynchReserved, sEth0), ev(CodeSmpSynchReserved, sEth1)),
		prpRow("без тега 802.1Q: eth0 + eth1 + prp0", vTriple, noVLAN, nil,
			ev(CodeVLANMissing, sEth0), ev(CodeVLANMissing, sEth1), ev(CodeVLANMissing, sPrp0)),
		prpRow("priority 6: eth0 + eth1 + prp0 — по событию на файл", vTriple, prio6, nil,
			ev(CodeVLANPriority, sFile), ev(CodeVLANPriority, Source{1, LANNone}), ev(CodeVLANPriority, sPrp0)),
		prpRow("priority 6: LAN A и B в одном файле", vOneFile, prio6, nil, ev(CodeVLANPriority, sFile)),
		prpRow("APPID 0x8000: prp0", vLRE, appid, nil, ev(CodeAPPIDRange, sFile)),
		prpRow("dst не групповой: prp0", vLRE, unicast, nil, ev(CodeDstMACBad, sFile).err()),
		prpRow("dst GOOSE 01-0C-CD-01: eth0", vEth0, goose, nil, ev(CodeDstMACBad, sEth0)),
		oneFile("svID от двух src MAC", svtest.Mix(svtest.Generate(one), svtest.Generate(twoMAC)),
			ev(CodeSvIDConflict, sFile)),
		oneFile("MU_ASYNC: gmIdentity 2 против 1",
			svtest.Mix(gm("AMU1", macA, 1), gm("AMU2", macB, 1), gm("AMU3", svtest.MAC{0x9C, 0xD3, 0x32, 0, 0, 3}, 2)),
			ev(CodeMUAsync, sFile).id("AMU3")),
	}
}

func TestDefectMatrix(t *testing.T) {
	for _, row := range mxMatrix() {
		t.Run(row.name, func(t *testing.T) {
			if row.skip != "" {
				t.Skip(row.skip)
			}
			names := row.names
			if names == nil {
				names = defaultNames(len(row.files))
			}
			res := runNamed(t, DefaultConfig(), names, row.files...)
			checkMatrix(t, res, row.want)
			if res.Overflow {
				t.Error("переполнение событий")
			}
			if row.check != nil {
				row.check(t, res)
			}
		})
	}
}

// checkMatrix сверяет все события результата с ожидаемыми.
func checkMatrix(t *testing.T, res *Result, want []mxEv) {
	t.Helper()
	codes := make([]Code, 0, len(want))
	for _, w := range want {
		codes = append(codes, w.code)
	}
	wantCodes(t, res, codes...)
	got := make([]int, len(want))
	for i := range res.Events {
		e := &res.Events[i]
		k := -1
		for j := range want {
			w := &want[j]
			if w.code == e.Code && w.src == e.Source && (w.svID == "" || w.svID == e.Stream.SvID) {
				k = j
				break
			}
		}
		if k < 0 {
			t.Errorf("лишнее событие %s", mxDescribe(e))
			continue
		}
		got[k]++
		w := &want[k]
		if e.Severity != w.sev || e.Flags != w.flags {
			t.Errorf("%s: ожидается серьёзность %s, флаги %v", mxDescribe(e), w.sev, w.flags.Names())
		}
		if w.count != 0 && e.Count != w.count {
			t.Errorf("%s: ожидается Count %d", mxDescribe(e), w.count)
		}
		if g := w.gap; g != nil {
			ok := e.LostByCnt == g[0] && e.LostByTime == g[1] && int64(e.Seconds) == g[2] &&
				(g[3] < 0 || int64(e.SeqGap) == g[3])
			if !ok {
				t.Errorf("%s: ожидаются потери по счётчику %d, по времени %d, N %d, SeqGap %d",
					mxDescribe(e), g[0], g[1], g[2], g[3])
			}
		}
	}
	for j, w := range want {
		if got[j] != w.n {
			t.Errorf("%s %+v %q: событий %d, ожидается %d", w.code, w.src, w.svID, got[j], w.n)
		}
	}
}

// checkBackPhase проверяет, что у каждого SMPCNT_BACK есть φ до и после
// со сдвигом shift и что φ есть в тексте события [PLAN, уточнения п. 11].
func checkBackPhase(t *testing.T, res *Result, shift time.Duration) {
	t.Helper()
	for _, e := range eventsByCode(res)[CodeSmpCntBack] {
		d := wrapHalf(e.PhaseAfter - e.PhaseBefore)
		if !e.HasPhase || abs64(d-shift.Nanoseconds()) > 5000 {
			t.Errorf("%s: φ %v %d → %d, ожидается сдвиг %v", mxDescribe(&e), e.HasPhase,
				e.PhaseBefore, e.PhaseAfter, shift)
		}
		want := fmt.Sprintf(", φ %s → %s", FormatPhase(e.PhaseBefore), FormatPhase(e.PhaseAfter))
		if msg := e.Message(); !strings.Contains(msg, want) {
			t.Errorf("текст %q: нет %q", msg, want)
		}
	}
}

func mxDescribe(e *Event) string {
	return fmt.Sprintf("%s %s %s src=%+v кадры %d–%d count=%d флаги %v %d→%d dt=%d cnt=%d time=%d N=%d seq=%d",
		e.Code, e.Severity, e.Stream.SvID, e.Source, e.StartFrame, e.EndFrame, e.Count, e.Flags.Names(),
		e.Before, e.After, e.Dt, e.LostByCnt, e.LostByTime, e.Seconds, e.SeqGap)
}
