package report

import (
	"bufio"
	"encoding/csv"
	"io"
	"strconv"
)

// CSV событий: UTF-8 с BOM (иначе Excel читает кириллицу как ANSI),
// разделитель Options.CSVComma (по умолчанию «;» — Excel в русской
// локали), строки CRLF. Время — в поясе отчёта, с обозначением пояса.

// DefaultCSVComma — разделитель CSV по умолчанию.
const DefaultCSVComma = ';'

// utf8BOM — метка порядка байт UTF-8.
const utf8BOM = "\xEF\xBB\xBF"

// csvHeader — колонки CSV событий; у колонок времени — обозначение пояса.
func (r *Report) csvHeader() []string {
	zone := " (" + r.Zone.Abbrev + ")"
	return []string{
		"№", "Код", "Серьёзность", "svID", "src MAC", "Файл", "LAN",
		"Начало" + zone, "Конец" + zone, "Кадр начала", "Кадр конца", "Повторов",
		"Текст", "Атрибуты", "Флаги",
	}
}

// WriteEventsCSV пишет события в CSV, по одному без промежуточного среза.
func (r *Report) WriteEventsCSV(w io.Writer) error {
	bw := bufio.NewWriterSize(w, jsonBufSize)
	if _, err := bw.WriteString(utf8BOM); err != nil {
		return err
	}
	cw := csv.NewWriter(bw)
	cw.Comma = r.opts.CSVComma
	if cw.Comma == 0 {
		cw.Comma = DefaultCSVComma
	}
	cw.UseCRLF = true
	if err := cw.Write(r.csvHeader()); err != nil {
		return err
	}
	rec := make([]string, 15)
	for i := range r.res.Events {
		ev := r.Event(i)
		rec[0] = strconv.Itoa(i + 1)
		rec[1], rec[2] = ev.Code, ev.SeverityText()
		rec[3], rec[4] = ev.SvID, ""
		if ev.HasSrc {
			rec[4] = ev.Src.String()
		}
		rec[5], rec[6] = ev.Frame.FileName, ev.lanText()
		rec[7], rec[8] = ev.Start.String(), ev.End.String()
		rec[9] = strconv.FormatUint(ev.StartFrame, 10)
		rec[10] = strconv.FormatUint(ev.EndFrame, 10)
		rec[11] = strconv.FormatUint(uint64(ev.Count), 10)
		rec[12], rec[13], rec[14] = ev.Message, ev.AttrsText(), ev.FlagsText()
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return err
	}
	return bw.Flush()
}

// lanText — LAN источника; у объединённого потока — и LAN кадра:
// «A+B (кадр из B)».
func (e *Event) lanText() string {
	if e.Source.LAN != e.Frame.LAN {
		return e.Source.LAN + " (кадр из " + e.Frame.LAN + ")"
	}
	return e.Source.LAN
}
