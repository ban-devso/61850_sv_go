package web

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
	"github.com/ban-devso/61850_sv_go/internal/report"
)

// Пределы страницы issues [06].
const (
	issuesLimitDefault = 200
	issuesLimitMax     = 5000
)

// Порядки сортировки issues [06].
const (
	sortTime = iota
	sortTimeDesc
	sortSev
	sortCode
	sortStream
	numSorts
)

var sortNames = map[string]int{
	"time": sortTime, "-time": sortTimeDesc, "sev": sortSev, "code": sortCode, "stream": sortStream,
}

// issueIndex — компактные поля событий для фильтра без построения текста:
// фильтр по 200 000 событий — десятки миллисекунд. Текст для поиска q и
// порядки сортировки строятся при первом запросе, которому они нужны.
type issueIndex struct {
	rep    *report.Report
	res    *analysis.Result
	stream []int32
	code   []analysis.Code
	sev    []analysis.Severity
	start  []int64
	end    []int64

	textOnce sync.Once
	text     []string // текст, svID, src MAC и код в нижнем регистре

	sortMu sync.Mutex
	orders [numSorts][]int32
}

func newIssueIndex(res *analysis.Result, rep *report.Report) *issueIndex {
	n := len(res.Events)
	ix := &issueIndex{
		rep: rep, res: res,
		stream: make([]int32, n), code: make([]analysis.Code, n), sev: make([]analysis.Severity, n),
		start: make([]int64, n), end: make([]int64, n),
	}
	for i := range res.Events {
		ev := &res.Events[i]
		ix.stream[i] = int32(rep.EventStream(i)) //nolint:gosec // потоков меньше 2³¹
		ix.code[i], ix.sev[i] = ev.Code, ev.Severity
		ix.start[i], ix.end[i] = ev.StartTS, ev.EndTS
	}
	return ix
}

// texts — строки поиска q (строятся один раз).
func (ix *issueIndex) texts() []string {
	ix.textOnce.Do(func() {
		loc := ix.rep.Location()
		ix.text = make([]string, len(ix.res.Events))
		var sb strings.Builder
		for i := range ix.res.Events {
			ev := &ix.res.Events[i]
			sb.Reset()
			sb.WriteString(ev.MessageIn(loc))
			sb.WriteByte('\n')
			sb.WriteString(ev.Stream.SvID)
			if ev.Stream != (analysis.StreamKey{}) {
				sb.WriteByte('\n')
				sb.WriteString(report.MAC(ev.Stream.Src).String())
			}
			sb.WriteByte('\n')
			sb.WriteString(ev.Code.String())
			ix.text[i] = strings.ToLower(sb.String())
		}
	})
	return ix.text
}

// order — индексы событий в порядке сортировки k (nil — как в отчёте).
func (ix *issueIndex) order(k int) []int32 {
	if k == sortTime {
		return nil
	}
	ix.sortMu.Lock()
	defer ix.sortMu.Unlock()
	if o := ix.orders[k]; o != nil {
		return o
	}
	n := len(ix.code)
	o := make([]int32, n)
	for i := range o {
		o[i] = int32(i) //nolint:gosec // событий меньше 2³¹
	}
	switch k {
	case sortTimeDesc:
		slices.Reverse(o)
	case sortSev:
		// E, W, I; внутри — по времени.
		slices.SortStableFunc(o, func(a, b int32) int { return cmp.Compare(ix.sev[b], ix.sev[a]) })
	case sortCode:
		slices.SortStableFunc(o, func(a, b int32) int {
			return strings.Compare(ix.code[a].String(), ix.code[b].String())
		})
	case sortStream:
		slices.SortStableFunc(o, func(a, b int32) int { return cmp.Compare(ix.stream[a], ix.stream[b]) })
	default:
	}
	ix.orders[k] = o
	return o
}

// issueFilter — фильтр issues [06].
type issueFilter struct {
	streams  map[int32]bool
	codes    map[analysis.Code]bool
	sevs     map[analysis.Severity]bool
	from, to int64
	hasFrom  bool
	hasTo    bool
	q        string
	offset   int
	limit    int
	sort     int
}

// errBadCode — неизвестный код события в фильтре.
var errBadCode = errors.New("неизвестный код события")

// codeByName — коды событий по имени.
var codeByName = func() map[string]analysis.Code {
	m := make(map[string]analysis.Code, analysis.NumCodes)
	for c := analysis.Code(1); int(c) < analysis.NumCodes; c++ {
		m[c.String()] = c
	}
	return m
}()

// parseIssueFilter разбирает параметры запроса.
func parseIssueFilter(v url.Values) (*issueFilter, error) {
	f := &issueFilter{limit: issuesLimitDefault}
	if err := f.parseSets(v); err != nil {
		return nil, err
	}
	if err := f.parseRange(v); err != nil {
		return nil, err
	}
	return f, nil
}

// parseSets разбирает списки stream, code, sev.
func (f *issueFilter) parseSets(v url.Values) error {
	for _, s := range list(v.Get("stream")) {
		n, err := strconv.Atoi(s)
		if err != nil {
			return fmt.Errorf("stream: ожидается индекс потока, получено %q", s)
		}
		if f.streams == nil {
			f.streams = map[int32]bool{}
		}
		f.streams[int32(n)] = true //nolint:gosec // индекс сравнивается с int32
	}
	for _, s := range list(v.Get("code")) {
		c, ok := codeByName[strings.ToUpper(s)]
		if !ok {
			return fmt.Errorf("code: %w %q", errBadCode, s)
		}
		if f.codes == nil {
			f.codes = map[analysis.Code]bool{}
		}
		f.codes[c] = true
	}
	for _, s := range list(v.Get("sev")) {
		var sev analysis.Severity
		switch strings.ToUpper(s) {
		case "E":
			sev = analysis.Error
		case "W":
			sev = analysis.Warning
		case "I":
			sev = analysis.Info
		default:
			return fmt.Errorf("sev: ожидается E, W или I, получено %q", s)
		}
		if f.sevs == nil {
			f.sevs = map[analysis.Severity]bool{}
		}
		f.sevs[sev] = true
	}
	return nil
}

// parseRange разбирает интервал, q, страницу и сортировку.
func (f *issueFilter) parseRange(v url.Values) error {
	var err error
	if s := v.Get("from"); s != "" {
		if f.from, err = strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("from: ожидается метка в нс, получено %q", s)
		}
		f.hasFrom = true
	}
	if s := v.Get("to"); s != "" {
		if f.to, err = strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("to: ожидается метка в нс, получено %q", s)
		}
		f.hasTo = true
	}
	f.q = strings.ToLower(strings.TrimSpace(v.Get("q")))
	if s := v.Get("offset"); s != "" {
		if f.offset, err = strconv.Atoi(s); err != nil || f.offset < 0 {
			return fmt.Errorf("offset: ожидается число ≥ 0, получено %q", s)
		}
	}
	if s := v.Get("limit"); s != "" {
		if f.limit, err = strconv.Atoi(s); err != nil || f.limit < 0 {
			return fmt.Errorf("limit: ожидается число ≥ 0, получено %q", s)
		}
		f.limit = min(f.limit, issuesLimitMax)
	}
	f.sort = sortTime
	if s := v.Get("sort"); s != "" {
		k, ok := sortNames[s]
		if !ok {
			return fmt.Errorf("sort: ожидается time, -time, sev, code или stream, получено %q", s)
		}
		f.sort = k
	}
	return nil
}

// list — значения через запятую без пустых.
func list(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// match сообщает, проходит ли событие i фильтр (кроме q).
func (f *issueFilter) match(ix *issueIndex, i int) bool {
	switch {
	case f.streams != nil && !f.streams[ix.stream[i]]:
		return false
	case f.codes != nil && !f.codes[ix.code[i]]:
		return false
	case f.sevs != nil && !f.sevs[ix.sev[i]]:
		return false
	case f.hasFrom && ix.end[i] < f.from:
		return false
	case f.hasTo && ix.start[i] > f.to:
		return false
	}
	return true
}

// query возвращает число подходящих событий и индексы страницы.
func (ix *issueIndex) query(f *issueFilter) (total int, page []int) {
	var text []string
	if f.q != "" {
		text = ix.texts()
	}
	order := ix.order(f.sort)
	n := len(ix.code)
	for k := range n {
		i := k
		if order != nil {
			i = int(order[k])
		}
		if !f.match(ix, i) || text != nil && !strings.Contains(text[i], f.q) {
			continue
		}
		if total >= f.offset && len(page) < f.limit {
			page = append(page, i)
		}
		total++
	}
	return total, page
}

// issuesJSON — ответ issues [06].
type issuesJSON struct {
	Total  int                   `json:"total"`
	Offset int                   `json:"offset"`
	Limit  int                   `json:"limit"`
	Items  []report.IndexedEvent `json:"items"`
}

func (s *Server) handleIssues(w http.ResponseWriter, r *http.Request) {
	_, _, rep, ix := s.doneEntry(w, r)
	if ix == nil {
		return
	}
	f, err := parseIssueFilter(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	total, page := ix.query(f)
	out := issuesJSON{Total: total, Offset: f.offset, Limit: f.limit, Items: make([]report.IndexedEvent, len(page))}
	for k, i := range page {
		out.Items[k] = rep.IndexedEvent(i)
	}
	writeJSON(w, http.StatusOK, out)
}
