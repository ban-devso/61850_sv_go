package report

import (
	"archive/zip"
	"cmp"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xuri/excelize/v2"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// xlsx отчёта [02, 3.6]: листы «Потоки», «Ошибки», «Предупреждения»,
// «Информация». Над таблицей каждого листа — шапка (инструмент, время
// анализа, пояс, файлы, события, переполнение) по строке на ячейку A,
// затем строка заголовков: закреплена, с автофильтром на всю таблицу.
// Время — строкой Time.Text (дата и мкс; даты Excel теряют мкс), пояс —
// в заголовке колонки. Числа — числами, единицы — в заголовке.
//
// Листы пишутся StreamWriter, архив — сразу в w: память не растёт с числом
// событий (до Config.MaxEvents), кроме буферов excelize во временных
// файлах.

// Имена листов.
const (
	SheetStreams  = "Потоки"
	SheetErrors   = "Ошибки"
	SheetWarnings = "Предупреждения"
	SheetInfo     = "Информация"
)

// Ширина колонок — по содержимому (символов), в пределах xlsxMinWidth…
// xlsxColWidth; колонки с переносом (описание события) — до xlsxMaxWidth.
const (
	xlsxMinWidth = 6
	xlsxColWidth = 50
	xlsxMaxWidth = 80
	// xlsxWidthSample — событий листа, по которым подбирается ширина.
	xlsxWidthSample = 1000
	// xlsxHeaderHeight — высота строки заголовков, пт (три строки текста).
	xlsxHeaderHeight = 45
)

// combinedFileText — колонка «Файл» объединённого потока LAN A+B.
const combinedFileText = "объединённый A+B"

// Стили колонок.
const (
	colText    = iota
	colFloat   // число с тремя знаками после запятой
	colPercent // доля в процентах
	colWrap    // текст с переносом
)

type xlsxStyles struct {
	title, header, float, percent, wrap int
}

type xlsxWriter struct {
	r  *Report
	f  *excelize.File
	st xlsxStyles
}

// WriteXLSX пишет отчёт в формате xlsx.
func (r *Report) WriteXLSX(w io.Writer) (err error) {
	f := excelize.NewFile()
	defer func() { err = errors.Join(err, f.Close()) }()
	x := &xlsxWriter{r: r, f: f}
	if err := x.newStyles(); err != nil {
		return err
	}
	if err := f.SetSheetName(f.GetSheetName(0), SheetStreams); err != nil {
		return err
	}
	for _, s := range []string{SheetErrors, SheetWarnings, SheetInfo} {
		if _, err := f.NewSheet(s); err != nil {
			return err
		}
	}
	if err := x.writeStreams(); err != nil {
		return err
	}
	for _, s := range []struct {
		sheet string
		sev   analysis.Severity
	}{{SheetErrors, analysis.Error}, {SheetWarnings, analysis.Warning}, {SheetInfo, analysis.Info}} {
		if err := x.writeEvents(s.sheet, s.sev); err != nil {
			return err
		}
	}
	// File.Write собирает архив целиком в памяти; с ZipWriter поверх w
	// WriteToBuffer пишет его сразу в w, а буфер остаётся пустым (он нужен
	// только для записей zip64 — листов больше 4 ГиБ).
	f.SetZipWriter(func(io.Writer) excelize.ZipWriter { return zip.NewWriter(w) })
	_, err = f.WriteToBuffer()
	return err
}

func (x *xlsxWriter) newStyles() error {
	border := []excelize.Border{
		{Type: "left", Color: "A6A6A6", Style: 1},
		{Type: "right", Color: "A6A6A6", Style: 1},
		{Type: "top", Color: "A6A6A6", Style: 1},
		{Type: "bottom", Color: "A6A6A6", Style: 1},
	}
	float := "0.000"
	styles := []struct {
		id *int
		s  *excelize.Style
	}{
		{&x.st.title, &excelize.Style{Font: &excelize.Font{Bold: true, Size: 12}}},
		{&x.st.header, &excelize.Style{
			Font:      &excelize.Font{Bold: true},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"DDEBF7"}},
			Border:    border,
			Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center", WrapText: true},
		}},
		{&x.st.float, &excelize.Style{CustomNumFmt: &float}},
		{&x.st.percent, &excelize.Style{NumFmt: 10}}, // 0.00%
		{&x.st.wrap, &excelize.Style{Alignment: &excelize.Alignment{Vertical: "top", WrapText: true}}},
	}
	for _, s := range styles {
		id, err := x.f.NewStyle(s.s)
		if err != nil {
			return err
		}
		*s.id = id
	}
	return nil
}

// xlsxMetaRows — строк шапки над заголовками таблицы.
func xlsxMetaRows(r *Report) int { return 4 + len(r.Files) }

// metaLines — строки шапки листа sheet с rows строками таблицы.
func (x *xlsxWriter) metaLines(sheet string, rows int) []string {
	r := x.r
	tool := r.Tool.Name
	if r.Tool.Version != "" {
		tool += " " + r.Tool.Version
	}
	lines := make([]string, 0, xlsxMetaRows(r))
	lines = append(lines,
		tool+" — анализ потоков SV IEC 61850-9-2, лист «"+sheet+"», строк: "+strconv.Itoa(rows),
		"Время анализа: "+r.AnalyzedAt.String()+", длительность "+analysis.FormatDuration(int64(r.Duration)),
		"Часовой пояс: "+r.Zone.String()+" — все времена таблицы в этом поясе",
	)
	for i := range r.Files {
		f := &r.Files[i]
		s := "Файл " + strconv.Itoa(i+1) + " — " + f.Name + ": кадров " + u64(f.Frames) + ", первый "
		if f.First.IsZero() {
			s += "—"
		} else {
			s += f.First.String() + ", последний " + f.Last.String()
		}
		s += "; SV-кадров " + u64(f.SVFrames)
		if f.Role != analysis.RoleNone {
			s += "; интерфейс: " + f.Role.Text()
		}
		lines = append(lines, s)
	}
	c := r.Counts
	s := "События (с повторами): ошибок " + u64(c.E) + ", предупреждений " + u64(c.W) +
		", информации " + u64(c.I) + ", всего " + u64(c.Total) + ". Переполнение: "
	if r.Overflow {
		s += "да — сохранены первые " + strconv.Itoa(r.NumEvents()) + " событий, счётчики полные"
	} else {
		s += "нет"
	}
	return append(lines, s)
}

// xlsxColumn — колонка таблицы: заголовок, стиль, ширина по содержимому.
type xlsxColumn struct {
	name  string
	style int
	width int
}

// begin готовит лист: автофильтр на заголовки и rows строк, закрепление
// под заголовками, ширину и стили колонок; пишет шапку и заголовки.
// Возвращает StreamWriter и номер первой строки данных.
func (x *xlsxWriter) begin(sheet string, cols []xlsxColumn, rows int) (*excelize.StreamWriter, int, error) {
	hdr := xlsxMetaRows(x.r) + 1
	last, err := excelize.ColumnNumberToName(len(cols))
	if err != nil {
		return nil, 0, err
	}
	// Автофильтр задаётся до StreamWriter: тот переносит его в лист.
	ref := "A" + strconv.Itoa(hdr) + ":" + last + strconv.Itoa(hdr+rows)
	if err := x.f.AutoFilter(sheet, ref, nil); err != nil {
		return nil, 0, err
	}
	sw, err := x.f.NewStreamWriter(sheet)
	if err != nil {
		return nil, 0, err
	}
	top := "A" + strconv.Itoa(hdr+1)
	if err := sw.SetPanes(&excelize.Panes{
		Freeze: true, YSplit: hdr, TopLeftCell: top, ActivePane: "bottomLeft",
		Selection: []excelize.Selection{{SQRef: top, ActiveCell: top, Pane: "bottomLeft"}},
	}); err != nil {
		return nil, 0, err
	}
	for i, c := range cols {
		if err := sw.SetColWidth(i+1, i+1, colWidth(c)); err != nil {
			return nil, 0, err
		}
		if id := x.colStyle(c.style); id != 0 {
			if err := sw.SetColStyle(i+1, i+1, id); err != nil {
				return nil, 0, err
			}
		}
	}
	for i, line := range x.metaLines(sheet, rows) {
		var v any = line
		if i == 0 {
			v = excelize.Cell{StyleID: x.st.title, Value: line}
		}
		if err := sw.SetRow("A"+strconv.Itoa(i+1), []any{v}); err != nil {
			return nil, 0, err
		}
	}
	head := make([]any, len(cols))
	for i, c := range cols {
		head[i] = excelize.Cell{StyleID: x.st.header, Value: c.name}
	}
	if err := sw.SetRow("A"+strconv.Itoa(hdr), head, excelize.RowOpts{Height: xlsxHeaderHeight}); err != nil {
		return nil, 0, err
	}
	return sw, hdr + 1, nil
}

func (x *xlsxWriter) colStyle(style int) int {
	switch style {
	case colFloat:
		return x.st.float
	case colPercent:
		return x.st.percent
	case colWrap:
		return x.st.wrap
	default:
		return 0
	}
}

// colWidth — ширина колонки: по содержимому и самому длинному слову
// заголовка (он переносится), в пределах xlsxMinWidth…xlsxColWidth
// (с переносом — xlsxMaxWidth).
func colWidth(c xlsxColumn) float64 {
	w := c.width
	for word := range strings.FieldsSeq(c.name) {
		w = max(w, utf8.RuneCountInString(word))
	}
	limit := xlsxColWidth
	if c.style == colWrap {
		limit = xlsxMaxWidth
	}
	return float64(min(max(w+2, xlsxMinWidth), limit))
}

// fit расширяет колонки под значения строки.
func fit(cols []xlsxColumn, row []any) {
	for i, v := range row {
		cols[i].width = max(cols[i].width, valueWidth(v))
	}
}

// valueWidth — ширина значения ячейки в символах.
func valueWidth(v any) int {
	switch v := v.(type) {
	case string:
		w := 0
		for line := range strings.SplitSeq(v, "\n") {
			w = max(w, utf8.RuneCountInString(line))
		}
		return w
	case float64:
		return len(strconv.FormatFloat(v, 'f', 3, 64))
	case int:
		return len(strconv.Itoa(v))
	case uint64:
		return len(u64(v))
	case uint32:
		return len(u64(uint64(v)))
	default:
		return 0
	}
}

func (x *xlsxWriter) writeStreams() error {
	defs := streamColumns(x.r.Zone.Abbrev)
	cols := make([]xlsxColumn, len(defs))
	for i, d := range defs {
		cols[i] = xlsxColumn{name: d.name, style: d.style}
	}
	row := make([]any, len(defs))
	values := func(s *Stream) []any {
		for i, d := range defs {
			row[i] = d.val(s)
		}
		return row
	}
	for i := range x.r.Streams {
		fit(cols, values(&x.r.Streams[i]))
	}
	sw, n, err := x.begin(SheetStreams, cols, len(x.r.Streams))
	if err != nil {
		return err
	}
	for i := range x.r.Streams {
		if err := sw.SetRow("A"+strconv.Itoa(n+i), values(&x.r.Streams[i])); err != nil {
			return err
		}
	}
	return sw.Flush()
}

// eventHeader — заголовки листов событий; у времени — пояс.
func eventHeader(r *Report) []string {
	zone := " (" + r.Zone.Abbrev + ")"
	return []string{
		"№", "Код", "Текст", "svID", "src MAC", "Файл", "LAN", "Начало" + zone, "Конец" + zone,
		"Кадр начала", "Кадр конца", "Повторов", "Атрибуты", "Флаги",
	}
}

// eventTextCol — индекс колонки «Текст» (с переносом).
const eventTextCol = 2

func (x *xlsxWriter) writeEvents(sheet string, sev analysis.Severity) error {
	header := eventHeader(x.r)
	cols := make([]xlsxColumn, len(header))
	for i, h := range header {
		cols[i] = xlsxColumn{name: h}
	}
	cols[eventTextCol].style = colWrap
	row := make([]any, len(header))
	events := x.r.res.Events
	var rows int
	for i := range events {
		if events[i].Severity != sev {
			continue
		}
		if rows < xlsxWidthSample {
			ev := x.r.Event(i)
			fit(cols, eventRow(row, &ev))
		}
		rows++
	}
	sw, n, err := x.begin(sheet, cols, rows)
	if err != nil {
		return err
	}
	for i := range events {
		if events[i].Severity != sev {
			continue
		}
		ev := x.r.Event(i)
		if err := sw.SetRow("A"+strconv.Itoa(n), eventRow(row, &ev)); err != nil {
			return err
		}
		n++
	}
	return sw.Flush()
}

// eventRow заполняет row значениями события.
func eventRow(row []any, ev *Event) []any {
	row[0] = ev.Index + 1
	row[1], row[2] = ev.Code, ev.Message
	row[3], row[4] = text(ev.SvID), nil
	if ev.HasSrc {
		row[4] = ev.Src.String()
	}
	row[5], row[6] = text(ev.Frame.FileName), ev.lanText()
	row[7], row[8] = timeText(ev.Start), timeText(ev.End)
	row[9], row[10], row[11] = ev.StartFrame, ev.EndFrame, ev.Count
	row[12], row[13] = text(ev.AttrsText()), text(ev.FlagsText())
	return row
}

// streamColumn — колонка листа «Потоки».
type streamColumn struct {
	name  string
	style int
	val   func(s *Stream) any // nil — пустая ячейка
}

// streamHeader — заголовки листа «Потоки».
func streamHeader(r *Report) []string {
	defs := streamColumns(r.Zone.Abbrev)
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.name
	}
	return out
}

// streamColumns — колонки листа «Потоки»: сначала таблица legacy [02, 2.4]
// в том же порядке, затем метрики P0 [02, 3.5] и P1 (соответствие полям —
// doc.go). zone — обозначение пояса для колонок времени.
func streamColumns(zone string) []streamColumn {
	z := " (" + zone + ")"
	return []streamColumn{
		// Таблица legacy [02, 2.4].
		{"svID", colText, func(s *Stream) any { return s.ID.SvID }},
		{"noASDU", colText, func(s *Stream) any { return s.Format.NoASDU }},
		{"Кол-во пакетов (ASDU)", colText, func(s *Stream) any { return s.Format.ASDUs }},
		{"Время smpCnt=0, последний" + z, colText, func(s *Stream) any { return timeText(s.SmpCnt0.Last) }},
		{"MAC Source", colText, func(s *Stream) any { return s.ID.Src.String() }},
		{"Производитель", colText, func(s *Stream) any { return text(s.ID.SrcVendor) }},
		{"MAC Destination", colText, func(s *Stream) any { return s.ID.Dst.String() }},
		{"Частота, отсч./с", colText, func(s *Stream) any { return positive(s.Rate.Rate) }},
		{"smpSynch", colText, func(s *Stream) any { return int(s.Sync.Last) }},
		{"Мин smpCnt", colText, func(s *Stream) any { return s.SmpCnt.Min }},
		{"Макс smpCnt", colText, func(s *Stream) any { return s.SmpCnt.Max }},
		{"Порядок smpCnt", colText, func(s *Stream) any { return s.SmpCnt.OrderText() }},
		{"VLAN ID", colText, func(s *Stream) any { return nonNegative(s.ID.VLANID) }},
		{"PRP LanID", colText, func(s *Stream) any { return s.Source.LAN }},

		// Источник и идентификация.
		{"Файл", colText, func(s *Stream) any {
			if s.Source.Combined() {
				return combinedFileText
			}
			return s.Source.FileName
		}},
		{"Кадры", colText, func(s *Stream) any { return s.Format.Frames }},
		{"APPID", colText, func(s *Stream) any { return s.ID.APPID.String() }},
		{"VLAN priority", colText, func(s *Stream) any { return nonNegative(s.ID.VLANPriority) }},

		// Формат.
		{"noASDU мин", colText, func(s *Stream) any { return s.Format.NoASDUMin }},
		{"noASDU макс", colText, func(s *Stream) any { return s.Format.NoASDUMax }},
		{"Теги ASDU", colText, func(s *Stream) any { return text(s.Format.Tags) }},
		{"Каналов мин", colText, func(s *Stream) any { return s.Format.ChannelsMin }},
		{"Каналов макс", colText, func(s *Stream) any { return s.Format.ChannelsMax }},
		{"smpRate в кадрах", colText, func(s *Stream) any { return yesNo(s.Format.HasSmpRate) }},
		{"refrTm в кадрах", colText, func(s *Stream) any { return yesNo(s.Format.HasRefrTm) }},
		{"gmIdentity в кадрах", colText, func(s *Stream) any { return yesNo(s.Format.HasGmIdentity) }},
		{"confRev первый", colText, func(s *Stream) any { return s.Format.ConfRevFirst }},
		{"confRev последний", colText, func(s *Stream) any { return s.Format.ConfRevLast }},

		// Частота [02, 3.3].
		{"Источник частоты", colText, func(s *Stream) any { return s.Rate.ByText }},
		{"Оценка частоты по dt, отсч./с", colFloat, func(s *Stream) any { return s.Rate.Estimate }},
		{"Расхождение частоты", colText, func(s *Stream) any { return yesNo(s.Rate.Mismatch) }},

		// smpCnt (P1).
		{"Разрывов smpCnt", colText, func(s *Stream) any { return s.SmpCnt.Gaps }},
		{"Шагов назад smpCnt", colText, func(s *Stream) any { return s.SmpCnt.Backs }},
		{"Перезапусков MU", colText, func(s *Stream) any { return s.SmpCnt.Restarts }},
		{"Дублей", colText, func(s *Stream) any { return s.SmpCnt.Duplicates }},
		{"smpCnt вне диапазона", colText, func(s *Stream) any { return s.SmpCnt.OutOfRange }},

		// smpSynch [05, 1.3].
		{"smpSynch первый", colText, func(s *Stream) any { return int(s.Sync.First) }},
		{"Смен smpSynch", colText, func(s *Stream) any { return s.Sync.Changes }},
		{"smpSynch=0, с", colFloat, func(s *Stream) any { return seconds(s.Sync.Time[SyncNone]) }},
		{"smpSynch=1, с", colFloat, func(s *Stream) any { return seconds(s.Sync.Time[SyncLocal]) }},
		{"smpSynch=2, с", colFloat, func(s *Stream) any { return seconds(s.Sync.Time[SyncGlobal]) }},
		{"smpSynch прочие, с", colFloat, func(s *Stream) any { return seconds(s.Sync.Time[SyncOther]) }},

		// Фаза φ [05, 11.5]; без φ (smpSynch = 0) — пусто.
		{"φ медиана, мкс", colFloat, phaseVal(func(p *Phase) any { return micros(p.Median) })},
		{"φ мин, мкс", colFloat, phaseVal(func(p *Phase) any { return micros(p.Min) })},
		{"φ макс, мкс", colFloat, phaseVal(func(p *Phase) any { return micros(p.Max) })},
		{"Участков φ", colText, phaseVal(func(p *Phase) any { return len(p.Segments) })},
		{"Скачков φ", colText, phaseVal(func(p *Phase) any { return p.Jumps })},

		// Паузы.
		{"Паузы", colText, func(s *Stream) any { return s.Timing.Pauses }},
		{"Паузы, суммарно, с", colFloat, func(s *Stream) any { return seconds(s.Timing.PauseTime) }},
		{"Паузы в целые секунды", colText, func(s *Stream) any { return s.Timing.WholeSecondPauses }},

		// PRP; без RCT — пусто, пары — только у объединённого потока.
		{"PRP RCT", colText, func(s *Stream) any { return yesNo(s.PRP.RCT) }},
		{"PRP: где встречался", colText, prpVal(func(p *PRP) any { return p.LANs })},
		{"LAN A: кадры", colText, prpVal(func(p *PRP) any { return p.A.Frames })},
		{"LAN A: разрывы SeqNr", colText, prpVal(func(p *PRP) any { return p.A.SeqGaps })},
		{"LAN A: пропущено SeqNr", colText, prpVal(func(p *PRP) any { return p.A.SeqLost })},
		{"LAN A: LSDU bad", colText, prpVal(func(p *PRP) any { return p.A.LSDUBad })},
		{"LAN B: кадры", colText, prpVal(func(p *PRP) any { return p.B.Frames })},
		{"LAN B: разрывы SeqNr", colText, prpVal(func(p *PRP) any { return p.B.SeqGaps })},
		{"LAN B: пропущено SeqNr", colText, prpVal(func(p *PRP) any { return p.B.SeqLost })},
		{"LAN B: LSDU bad", colText, prpVal(func(p *PRP) any { return p.B.LSDUBad })},
		{"Wrong LAN, кадры", colText, prpVal(func(p *PRP) any { return p.WrongLAN })},
		{"A+B: пары", colText, combinedVal(func(p *PRP) any { return p.Pairs })},
		{"A+B: только A", colText, combinedVal(func(p *PRP) any { return p.OnlyA })},
		{"A+B: только B", colText, combinedVal(func(p *PRP) any { return p.OnlyB })},
		{"A+B: доля по одной LAN", colPercent, combinedVal(func(p *PRP) any { return p.OneLANShare })},

		// Время потока [PLAN, уточнения п. 12].
		{"Первый кадр" + z, colText, func(s *Stream) any { return timeText(s.Span.First) }},
		{"Последний кадр" + z, colText, func(s *Stream) any { return timeText(s.Span.Last) }},
		{"Задержка начала, мс", colFloat, func(s *Stream) any { return millis(s.Span.StartDelay) }},
		{"Раннее окончание, мс", colFloat, func(s *Stream) any { return millis(s.Span.EndEarly) }},

		// Моменты smpCnt = 0 (все — в JSON).
		{"smpCnt=0, число", colText, func(s *Stream) any { return s.SmpCnt0.Count }},
		{"smpCnt=0, первый" + z, colText, func(s *Stream) any { return timeText(s.SmpCnt0.First) }},

		// Метки и захват.
		{"Отрицательных dt", colText, func(s *Stream) any { return s.Timing.NegativeDt }},
		{"Потерь захвата", colText, func(s *Stream) any { return s.Capture.Losses }},
		{"Артефакт старта захвата", colText, func(s *Stream) any { return yesNo(s.Capture.StartArtifact) }},

		// Интервалы между кадрами (P1).
		{"dt p50, мкс", colFloat, func(s *Stream) any { return micros(s.Timing.DtP50) }},
		{"dt p99, мкс", colFloat, func(s *Stream) any { return micros(s.Timing.DtP99) }},
		{"dt мин, мкс", colFloat, func(s *Stream) any { return micros(s.Timing.DtMin) }},
		{"dt макс, мкс", colFloat, func(s *Stream) any { return micros(s.Timing.DtMax) }},
		{"Скачков dt (TIME_JITTER)", colText, func(s *Stream) any { return s.Timing.Jitter }},

		// Quality и датасет (P1); у объединённого потока — пусто.
		{"quality: признаки", colText, qualityVal(func(q *Quality) any { return cmp.Or(q.Attrs, "нет") })},
		{"quality: доля invalid", colPercent, qualityVal(func(q *Quality) any { return q.InvalidShare })},
		{"quality: доля questionable", colPercent, qualityVal(func(q *Quality) any { return q.QuestionableShare })},
		{"Каналы derived", colText, qualityVal(func(q *Quality) any { return text(q.Derived) })},
		{"Смен quality (QUALITY)", colText, qualityVal(func(q *Quality) any { return q.Changes })},
		{"Смен размера seqData", colText, qualityVal(func(q *Quality) any { return q.SizeChanges })},

		// HSR [05, 6.2]; без тега — пусто.
		{"HSR: кадры", colText, hsrVal(func(h *HSR) any { return h.Frames })},
		{"HSR: LSDU bad", colText, hsrVal(func(h *HSR) any { return h.LSDUBad })},

		// Конфигурация и идентификация (P1).
		{"Кадров с Simulate", colText, func(s *Stream) any { return s.Identity.SimulateFrames }},
		{"Смен confRev", colText, func(s *Stream) any { return s.Identity.ConfRevChanges }},
		{"ASDU с резервным smpSynch", colText, func(s *Stream) any { return s.Identity.SmpSynchReserved }},
		{"gmIdentity при smpSynch=2", colText, func(s *Stream) any { return strings.Join(s.Identity.GmIdentities, ", ") }},

		// Сохранённые события потока.
		{"События E", colText, func(s *Stream) any { return s.Events.E }},
		{"События W", colText, func(s *Stream) any { return s.Events.W }},
		{"События I", colText, func(s *Stream) any { return s.Events.I }},
	}
}

func phaseVal(f func(p *Phase) any) func(s *Stream) any {
	return func(s *Stream) any {
		if s.Phase.Samples == 0 {
			return nil
		}
		return f(&s.Phase)
	}
}

func qualityVal(f func(q *Quality) any) func(s *Stream) any {
	return func(s *Stream) any {
		if s.Quality.ASDUs == 0 {
			return nil
		}
		return f(&s.Quality)
	}
}

func hsrVal(f func(h *HSR) any) func(s *Stream) any {
	return func(s *Stream) any {
		if s.HSR.Frames == 0 {
			return nil
		}
		return f(&s.HSR)
	}
}

func prpVal(f func(p *PRP) any) func(s *Stream) any {
	return func(s *Stream) any {
		if !s.PRP.RCT {
			return nil
		}
		return f(&s.PRP)
	}
}

func combinedVal(f func(p *PRP) any) func(s *Stream) any {
	return func(s *Stream) any {
		if !s.Source.Combined() {
			return nil
		}
		return f(&s.PRP)
	}
}

// text — строка или nil (пустая ячейка).
func text(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// timeText — Time.Text или nil для нулевого времени.
func timeText(t Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Text()
}

func positive(v int) any {
	if v <= 0 {
		return nil
	}
	return v
}

func nonNegative(v int) any {
	if v < 0 {
		return nil
	}
	return v
}

func yesNo(b bool) string {
	if b {
		return "да"
	}
	return "нет"
}

func micros(d time.Duration) float64  { return float64(d) / float64(time.Microsecond) }
func millis(d time.Duration) float64  { return float64(d) / float64(time.Millisecond) }
func seconds(d time.Duration) float64 { return d.Seconds() }
func u64(v uint64) string             { return strconv.FormatUint(v, 10) }
