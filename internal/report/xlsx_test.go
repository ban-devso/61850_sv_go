package report

import (
	"archive/zip"
	"bytes"
	"io"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// xlsxBook — записанный отчёт, открытый заново для проверки.
type xlsxBook struct {
	f   *excelize.File
	raw []byte
}

func writeXLSX(t *testing.T, r *Report) xlsxBook {
	t.Helper()
	var buf bytes.Buffer
	if err := r.WriteXLSX(&buf); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("xlsx не открывается: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return xlsxBook{f: f, raw: buf.Bytes()}
}

func (b xlsxBook) rows(t *testing.T, sheet string) [][]string {
	t.Helper()
	rows, err := b.f.GetRows(sheet)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// sheetXML — XML листа sheet (для проверки autoFilter).
func (b xlsxBook) sheetXML(t *testing.T, sheet string) string {
	t.Helper()
	idx, err := b.f.GetSheetIndex(sheet)
	if err != nil || idx < 0 {
		t.Fatalf("нет листа %s: %v", sheet, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b.raw), int64(len(b.raw)))
	if err != nil {
		t.Fatal(err)
	}
	name := "xl/worksheets/sheet" + strconv.Itoa(idx+1) + ".xml"
	for _, zf := range zr.File {
		if zf.Name != name {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	t.Fatalf("нет %s", name)
	return ""
}

// checkTable проверяет шапку, строку заголовков, закрепление и автофильтр
// листа; возвращает номер строки заголовков (с 1) и строки таблицы.
func (b xlsxBook) checkTable(t *testing.T, r *Report, sheet string, header []string, n int) (int, [][]string) {
	t.Helper()
	rows := b.rows(t, sheet)
	hdr := xlsxMetaRows(r) + 1
	if len(rows) != hdr+n {
		t.Fatalf("%s: строк %d, ожидается %d (шапка %d + %d)", sheet, len(rows), hdr+n, hdr, n)
	}
	meta := make([]string, 0, hdr-1)
	for _, row := range rows[:hdr-1] {
		if len(row) != 1 {
			t.Errorf("%s: строка шапки %q — ожидается одна ячейка", sheet, row)
		}
		meta = append(meta, strings.Join(row, " "))
	}
	head := strings.Join(meta, "\n")
	for _, want := range []string{
		"svanalyzer v1.2.3", "Время анализа: " + r.AnalyzedAt.String(),
		"Часовой пояс: " + r.Zone.String(), "Переполнение: нет",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("%s: в шапке нет %q:\n%s", sheet, want, head)
		}
	}
	for _, f := range r.Files {
		want := f.Name + ": кадров " + strconv.FormatUint(f.Frames, 10) + ", первый "
		if !f.First.IsZero() {
			want += f.First.String() + ", последний " + f.Last.String()
		}
		if !strings.Contains(head, want) {
			t.Errorf("%s: в шапке нет файла %s:\n%s", sheet, f.Name, head)
		}
	}
	if got := rows[hdr-1]; strings.Join(got, "|") != strings.Join(header, "|") {
		t.Errorf("%s: заголовки\n%q\nожидается\n%q", sheet, got, header)
	}
	p, err := b.f.GetPanes(sheet)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Freeze || p.YSplit != hdr || p.TopLeftCell != "A"+strconv.Itoa(hdr+1) {
		t.Errorf("%s: закрепление %+v, ожидается под строкой %d", sheet, p, hdr)
	}
	// excelize пишет диапазон автофильтра абсолютным: $A$7:$N$9.
	first, _ := excelize.CoordinatesToCellName(1, hdr, true)
	last, _ := excelize.CoordinatesToCellName(len(header), hdr+n, true)
	ref := first + ":" + last
	if x := b.sheetXML(t, sheet); !strings.Contains(x, `<autoFilter ref="`+ref+`"`) {
		t.Errorf("%s: нет автофильтра %s", sheet, ref)
	}
	var filter bool
	for _, d := range b.f.GetDefinedName() {
		if d.Name == "_xlnm._FilterDatabase" && d.Scope == sheet {
			filter = true
		}
	}
	if !filter {
		t.Errorf("%s: нет имени _xlnm._FilterDatabase", sheet)
	}
	for c := 1; c <= len(header); c++ {
		col, _ := excelize.ColumnNumberToName(c)
		w, err := b.f.GetColWidth(sheet, col)
		if err != nil || w < xlsxMinWidth || w > xlsxMaxWidth {
			t.Errorf("%s: ширина колонки %s %.1f", sheet, col, w)
		}
	}
	return hdr, rows[hdr:]
}

// cellNumber проверяет, что ячейка — число, и возвращает его.
func (b xlsxBook) cellNumber(t *testing.T, sheet string, col, row int) float64 {
	t.Helper()
	cell, _ := excelize.CoordinatesToCellName(col, row)
	typ, err := b.f.GetCellType(sheet, cell)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := b.f.GetCellValue(sheet, cell, excelize.Options{RawCellValue: true})
	x, perr := strconv.ParseFloat(v, 64)
	if typ == excelize.CellTypeInlineString || typ == excelize.CellTypeSharedString || perr != nil {
		t.Errorf("%s!%s = %q (тип %d) — ожидается число", sheet, cell, v, typ)
	}
	return x
}

func (b xlsxBook) cellString(t *testing.T, sheet string, col, row int) string {
	t.Helper()
	cell, _ := excelize.CoordinatesToCellName(col, row)
	typ, err := b.f.GetCellType(sheet, cell)
	if err != nil {
		t.Fatal(err)
	}
	if typ != excelize.CellTypeInlineString {
		t.Errorf("%s!%s: тип %d — ожидается строка", sheet, cell, typ)
	}
	v, _ := b.f.GetCellValue(sheet, cell)
	return v
}

func colIndex(t *testing.T, header []string, name string) int {
	t.Helper()
	for i, h := range header {
		if h == name {
			return i + 1
		}
	}
	t.Fatalf("нет колонки %q в %q", name, header)
	return 0
}

// TestWriteXLSXStreams: лист «Потоки» — колонки legacy [02, 2.4] в начале,
// строка на поток (включая A+B), числа — числами, время — в поясе.
func TestWriteXLSXStreams(t *testing.T) {
	r := Build(pairResult(t), Options{
		Location: msk(t), Vendor: testVendor, Version: "v1.2.3",
		AnalyzedAt: time.Date(2026, 9, 25, 10, 0, 0, 0, time.UTC), Duration: 1500 * time.Millisecond,
	})
	b := writeXLSX(t, r)
	if got := b.f.GetSheetList(); strings.Join(got, ",") != "Потоки,Ошибки,Предупреждения,Информация" {
		t.Fatalf("листы %q", got)
	}
	header := streamHeader(r)
	legacy := []string{
		"svID", "noASDU", "Кол-во пакетов (ASDU)", "Время smpCnt=0, последний (MSK)",
		"MAC Source", "Производитель", "MAC Destination", "Частота, отсч./с", "smpSynch",
		"Мин smpCnt", "Макс smpCnt", "Порядок smpCnt", "VLAN ID", "PRP LanID",
	}
	if strings.Join(header[:len(legacy)], "|") != strings.Join(legacy, "|") {
		t.Errorf("колонки legacy %q", header[:len(legacy)])
	}
	hdr, rows := b.checkTable(t, r, SheetStreams, header, len(r.Streams))

	var ab, a int
	for i, s := range r.Streams {
		switch {
		case s.ID.SvID == "AMU9" && s.Source.Combined():
			ab = hdr + 1 + i
		case s.ID.SvID == "AMU9" && s.Source.LAN == "A":
			a = hdr + 1 + i
		}
	}
	if ab == 0 || a == 0 {
		t.Fatalf("нет строк AMU9: %q", rows)
	}
	s := findStream(t, r, "AMU9", "A")
	sh := SheetStreams
	if v := b.cellString(t, sh, 1, a); v != "AMU9" {
		t.Errorf("svID %q", v)
	}
	for _, c := range []struct {
		name string
		want float64
	}{
		{"noASDU", 1},
		{"Кол-во пакетов (ASDU)", 12000},
		{"Частота, отсч./с", 4000},
		{"smpSynch", 1},
		{"Мин smpCnt", 0},
		{"Макс smpCnt", 3999},
		{"VLAN ID", 0},
		{"Кадры", 12000},
		{"VLAN priority", 4},
		{"Паузы", 1},
		{"Паузы в целые секунды", 1},
		{"smpCnt=0, число", 3},
		{"LAN A: кадры", 12000},
		{"События E", float64(s.Events.E)},
	} {
		if got := b.cellNumber(t, sh, colIndex(t, header, c.name), a); got != c.want {
			t.Errorf("%s = %v, ожидается %v", c.name, got, c.want)
		}
	}
	if got := b.cellNumber(t, sh, colIndex(t, header, "Паузы, суммарно, с"), a); got < 0.999 || got > 1.001 {
		t.Errorf("суммарная пауза %v с", got)
	}
	if got := b.cellNumber(t, sh, colIndex(t, header, "dt p50, мкс"), a); got < 249 || got > 251 {
		t.Errorf("dt p50 %v мкс", got)
	}
	for _, c := range []struct{ name, want string }{
		{"Время smpCnt=0, последний (MSK)", s.SmpCnt0.Last.Text()},
		{"MAC Source", "9c:d3:32:00:00:09"},
		{"Производитель", "PLC Technology Ltd"},
		{"MAC Destination", "01:0c:cd:04:00:00"},
		{"Порядок smpCnt", "корректен"},
		{"PRP LanID", "A"},
		{"Файл", "eth0.pcap"},
		{"APPID", "0x4000"},
		{"Теги ASDU", "80 82 83 85 87"},
		{"Источник частоты", "перенос smpCnt"},
		{"Первый кадр (MSK)", "2022-11-01 03:00:00.975000"},
		{"smpRate в кадрах", "нет"},
	} {
		if got := b.cellString(t, sh, colIndex(t, header, c.name), a); got != c.want {
			t.Errorf("%s = %q, ожидается %q", c.name, got, c.want)
		}
	}
	// Объединённый поток помечен и несёт метрики пар A+B.
	if got := b.cellString(t, sh, colIndex(t, header, "Файл"), ab); got != combinedFileText {
		t.Errorf("файл A+B %q", got)
	}
	if got := b.cellString(t, sh, colIndex(t, header, "PRP LanID"), ab); got != "A+B" {
		t.Errorf("LAN A+B %q", got)
	}
	if got := b.cellNumber(t, sh, colIndex(t, header, "A+B: пары"), ab); got == 0 {
		t.Errorf("пар A+B %v", got)
	}
	// У потока одной LAN колонки пар пусты.
	cell, _ := excelize.CoordinatesToCellName(colIndex(t, header, "A+B: пары"), a)
	if v, _ := b.f.GetCellValue(sh, cell); v != "" {
		t.Errorf("пары у потока LAN A: %q", v)
	}
}

// TestWriteXLSXEvents: листы событий по серьёзности; пустой лист —
// шапка и заголовки.
func TestWriteXLSXEvents(t *testing.T) {
	r := Build(csvResult(), Options{Location: msk(t), Version: "v1.2.3"})
	b := writeXLSX(t, r)
	header := eventHeader(r)
	want := []string{
		"№", "Код", "Текст", "svID", "src MAC", "Файл", "LAN", "Начало (MSK)", "Конец (MSK)",
		"Кадр начала", "Кадр конца", "Повторов", "Атрибуты", "Флаги",
	}
	if strings.Join(header, "|") != strings.Join(want, "|") {
		t.Errorf("заголовки событий %q", header)
	}
	hdr, rows := b.checkTable(t, r, SheetErrors, header, 2)
	if rows[0][1] != "PUBLISHER_PAUSE" || rows[1][1] != "PRP_LAN_MISSING" {
		t.Errorf("ошибки %q", rows)
	}
	ev := r.Event(0)
	row := hdr + 1
	if got := b.cellString(t, SheetErrors, 3, row); got != ev.Message || !strings.Contains(got, "пауза") {
		t.Errorf("текст %q, ожидается %q", got, ev.Message)
	}
	if got := b.cellString(t, SheetErrors, 4, row); got != "AMU;9 \"x\"\ny" {
		t.Errorf("svID %q", got)
	}
	if got := b.cellString(t, SheetErrors, 8, row); got != "2022-11-01 01:48:22.999915" {
		t.Errorf("начало %q", got)
	}
	for _, c := range []struct {
		col  int
		want float64
	}{{1, 1}, {10, 50106}, {11, 50107}, {12, 1}} {
		if got := b.cellNumber(t, SheetErrors, c.col, row); got != c.want {
			t.Errorf("колонка %d = %v, ожидается %v", c.col, got, c.want)
		}
	}
	if got := b.cellString(t, SheetErrors, 13, row); got != ev.AttrsText() {
		t.Errorf("атрибуты %q", got)
	}
	if got := b.cellString(t, SheetErrors, 14, row); got != "артефакт старта захвата" {
		t.Errorf("флаги %q", got)
	}
	if got := b.cellString(t, SheetErrors, 7, row+1); got != "A+B (кадр из B)" {
		t.Errorf("LAN A+B %q", got)
	}

	_, rows = b.checkTable(t, r, SheetWarnings, header, 1)
	if rows[0][1] != "CAPTURE_TIME_BACK" || rows[0][0] != "3" {
		t.Errorf("предупреждения %q", rows)
	}
	b.checkTable(t, r, SheetInfo, header, 0)

	// Перенос текста в колонке описания.
	style, err := b.f.GetCellStyle(SheetErrors, "C"+strconv.Itoa(row))
	if err != nil {
		t.Fatal(err)
	}
	st, err := b.f.GetStyle(style)
	if err != nil || st.Alignment == nil || !st.Alignment.WrapText {
		t.Errorf("нет переноса в колонке текста: %+v, %v", st, err)
	}
	// Заголовок — жирный с заливкой.
	style, _ = b.f.GetCellStyle(SheetErrors, "A"+strconv.Itoa(hdr))
	if st, err := b.f.GetStyle(style); err != nil || st.Font == nil || !st.Font.Bold || len(st.Fill.Color) == 0 {
		t.Errorf("стиль заголовка %+v, %v", st, err)
	}
}

// TestWriteXLSXOverflow: флаг переполнения в шапке.
func TestWriteXLSXOverflow(t *testing.T) {
	res := csvResult()
	res.Overflow = true
	r := Build(res, Options{Location: time.UTC})
	b := writeXLSX(t, r)
	rows := b.rows(t, SheetStreams)
	var found bool
	for _, row := range rows[:xlsxMetaRows(r)] {
		if len(row) > 0 && strings.Contains(row[0], "Переполнение: да") {
			found = true
		}
	}
	if !found {
		t.Errorf("нет флага переполнения: %q", rows)
	}
}

// manyEvents — результат с n событиями одного потока, E/W/I поровну.
func manyEvents(n int) *analysis.Result {
	res := csvResult()
	base := res.Events[0]
	res.Events = make([]analysis.Event, n)
	sev := []analysis.Severity{analysis.Error, analysis.Warning, analysis.Info}
	for i := range res.Events {
		ev := base
		ev.Severity = sev[i%3]
		ev.StartFrame, ev.EndFrame = uint64(2*i), uint64(2*i+1)
		ev.StartTS += int64(i) * int64(time.Millisecond)
		ev.EndTS += int64(i) * int64(time.Millisecond)
		res.Events[i] = ev
	}
	res.Counts[analysis.CodePublisherPause] = uint64(n)
	return res
}

// TestWriteXLSXMany: число строк листов при многих событиях.
func TestWriteXLSXMany(t *testing.T) {
	const n = 3000
	r := Build(manyEvents(n), Options{Location: time.UTC})
	b := writeXLSX(t, r)
	for _, sh := range []string{SheetErrors, SheetWarnings, SheetInfo} {
		if got := len(b.rows(t, sh)) - xlsxMetaRows(r) - 1; got != n/3 {
			t.Errorf("%s: строк %d, ожидается %d", sh, got, n/3)
		}
	}
}

// peakHeap замеряет пик HeapInuse во время f (опрос раз в 2 мс). GC
// на время замера частый (GOGC=10), чтобы пик был близок к живой куче,
// а не к накопленному мусору.
func peakHeap(f func()) uint64 {
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	var peak atomic.Uint64
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	base := ms.HeapInuse
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		var m runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				runtime.ReadMemStats(&m)
				if m.HeapInuse > base && m.HeapInuse-base > peak.Load() {
					peak.Store(m.HeapInuse - base)
				}
			}
		}
	})
	f()
	close(done)
	wg.Wait()
	return peak.Load()
}

// BenchmarkWriteXLSX — запись 20 000, 200 000 (MaxEvents) и 600 000
// событий; метрика peak-heap-MB — пик кучи сверх модели. StreamWriter
// держит в памяти до 16 МБ XML на лист, дальше пишет во временный файл:
// после этого порога пик не растёт с числом событий.
func BenchmarkWriteXLSX(b *testing.B) {
	for _, n := range []int{20_000, 200_000, 600_000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			r := Build(manyEvents(n), Options{Location: time.UTC})
			var size, peak uint64
			b.ReportAllocs()
			for b.Loop() {
				var cw countWriter
				peak = max(peak, peakHeap(func() {
					if err := r.WriteXLSX(&cw); err != nil {
						b.Fatal(err)
					}
				}))
				size = uint64(cw)
			}
			b.ReportMetric(float64(peak)/(1<<20), "peak-heap-MB")
			b.ReportMetric(float64(size)/(1<<20), "file-MB")
		})
	}
}

// countWriter считает записанные байты.
type countWriter uint64

func (c *countWriter) Write(p []byte) (int, error) {
	*c += countWriter(len(p))
	return len(p), nil
}
