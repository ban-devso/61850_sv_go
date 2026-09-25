package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/ban-devso/61850_sv_go/internal/capture"
	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// channelSize — размер канала seqData: INT32 + quality [05, 2].
const channelSize = 8

// dumpTimeLayout — RFC 3339 в UTC с наносекундами без отбрасывания нулей.
const dumpTimeLayout = "2006-01-02T15:04:05.000000000Z"

// dumpBufSize — буфер stdout: вывод идёт сотнями тысяч строк.
const dumpBufSize = 256 << 10

var (
	errDumpArgs = errors.New("dump: нужен ровно один файл дампа")
	errDumpStop = errors.New("достигнут limit")
)

// dumpOptions — флаги подкоманды dump.
type dumpOptions struct {
	path  string
	limit int    // 0 — без ограничения
	svid  string // "" — все кадры
	prp0  bool   // искать трейлер PRP-0 (decode.Options.PRP0)
}

// dumpLine — строка вывода dump: один кадр SV.
type dumpLine struct {
	N        uint64     `json:"n"`
	Time     string     `json:"time"`
	TS       int64      `json:"ts"`
	Src      string     `json:"src"`
	Dst      string     `json:"dst"`
	VLAN     []dumpVLAN `json:"vlan"`
	HSR      *dumpHSR   `json:"hsr,omitempty"`
	APPID    string     `json:"appid"`
	Length   uint16     `json:"length"`
	Simulate bool       `json:"simulate"`
	PRP      *dumpPRP   `json:"prp"` // null — трейлера RCT нет
	NoASDU   int        `json:"noasdu"`
	ASDU     []dumpASDU `json:"asdu"`
	Problems []string   `json:"problems"`
}

type dumpVLAN struct {
	Priority uint8  `json:"priority"`
	VID      uint16 `json:"vid"`
}

type dumpHSR struct {
	Path   uint8  `json:"path"`
	SeqNr  uint16 `json:"seqnr"`
	LSDUOK bool   `json:"lsdu_ok"`
}

type dumpPRP struct {
	LAN    string `json:"lan"` // "A", "B" или другой полубайт LanId в hex
	SeqNr  uint16 `json:"seqnr"`
	LSDU   uint16 `json:"lsdu"`
	LSDUOK bool   `json:"lsdu_ok"`
	PRP0   bool   `json:"prp0,omitempty"` // трейлер PRP-0 (без суффикса 0x88FB)
}

type dumpASDU struct {
	SvID     string `json:"svid"`
	SmpCnt   uint16 `json:"smpcnt"`
	ConfRev  uint32 `json:"confrev"`
	SmpSynch uint8  `json:"smpsynch"`
	Channels int    `json:"channels"`
	Valid    bool   `json:"valid"`
}

// dumpStats — счётчики для итоговой записи журнала.
type dumpStats struct {
	frames, sv, short, written uint64
}

// runDump выполняет `svanalyzer dump`: JSON Lines в out, по строке
// на кадр SV.
func runDump(ctx context.Context, args []string, out, errOut io.Writer, log *slog.Logger) (err error) {
	opts, err := parseDumpArgs(args, errOut)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	src, err := capture.Open(opts.path)
	if err != nil {
		return fmt.Errorf("dump: %w", err)
	}
	defer func() { err = errors.Join(err, src.Close()) }()

	bw := bufio.NewWriterSize(out, dumpBufSize)
	st, err := dumpFrames(ctx, src, bw, &opts)
	err = errors.Join(err, bw.Flush())
	log.Info("dump завершён", "file", opts.path, "frames", st.frames, "sv", st.sv,
		"short", st.short, "written", st.written)
	if err != nil {
		return fmt.Errorf("dump: %w", err)
	}
	return nil
}

// parseDumpArgs разбирает флаги dump; флаги допускаются и после имени файла.
func parseDumpArgs(args []string, errOut io.Writer) (dumpOptions, error) {
	var opts dumpOptions
	fs := flag.NewFlagSet("dump", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.IntVar(&opts.limit, "limit", 0, "вывести не более `N` кадров (0 — все)")
	fs.StringVar(&opts.svid, "svid", "", "только кадры, где есть ASDU с этим `svID`")
	fs.BoolVar(&opts.prp0, "prp0", false,
		"искать трейлер PRP-0 (4 байта без суффикса 0x88FB) эвристикой Wireshark")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(), "Использование: svanalyzer dump <файл> [--limit N] [--svid ID] [--prp0]")
		fs.PrintDefaults()
	}

	var files []string
	for {
		if err := fs.Parse(args); err != nil {
			return opts, fmt.Errorf("dump: %w", err)
		}
		if fs.NArg() == 0 {
			break
		}
		files = append(files, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(files) != 1 {
		return opts, errDumpArgs
	}
	if opts.limit < 0 {
		return opts, fmt.Errorf("dump: limit %d меньше 0", opts.limit)
	}
	opts.path = files[0]
	return opts, nil
}

// dumpFrames пишет кадры SV из src в w до конца файла или limit.
func dumpFrames(ctx context.Context, src capture.Source, w io.Writer, opts *dumpOptions) (dumpStats, error) {
	var (
		st   dumpStats
		f    decode.Frame
		line = dumpLine{VLAN: []dumpVLAN{}, Problems: []string{}}
		conv lineConv
	)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	svid := []byte(opts.svid)
	dopt := decode.Options{PRP0: opts.prp0}

	err := capture.Each(ctx, src, func(cf *capture.Frame) error {
		st.frames++
		switch err := f.DecodeWith(cf.Data, dopt); {
		case errors.Is(err, decode.ErrShort):
			st.short++
			return nil
		case err != nil:
			return nil // не SV
		}
		st.sv++
		if len(svid) > 0 && !hasSvID(&f, svid) {
			return nil
		}
		conv.fill(&line, cf, &f)
		if err := enc.Encode(&line); err != nil {
			return err
		}
		st.written++
		if opts.limit > 0 && st.written >= uint64(opts.limit) {
			return errDumpStop
		}
		return nil
	})
	if errors.Is(err, errDumpStop) {
		err = nil
	}
	return st, err
}

// hasSvID сообщает, есть ли в кадре ASDU с данным svID.
func hasSvID(f *decode.Frame, svid []byte) bool {
	for i := range f.ASDUs {
		if bytes.Equal(f.ASDUs[i].SvID, svid) {
			return true
		}
	}
	return false
}

// lineConv заполняет dumpLine, переиспользуя буферы между кадрами.
type lineConv struct {
	buf []byte
	hsr dumpHSR
	prp dumpPRP
}

func (c *lineConv) fill(l *dumpLine, cf *capture.Frame, f *decode.Frame) {
	c.buf = time.Unix(0, cf.TS).UTC().AppendFormat(c.buf[:0], dumpTimeLayout)
	l.N, l.Time, l.TS = cf.Num, string(c.buf), cf.TS
	l.Src, l.Dst = macString(f.Src), macString(f.Dst)

	l.VLAN = l.VLAN[:0]
	for i := range min(f.NVLAN, decode.MaxVLAN) {
		v := &f.VLANs[i]
		l.VLAN = append(l.VLAN, dumpVLAN{Priority: v.Priority, VID: v.VID})
	}
	l.HSR = nil
	if f.HSR.Present {
		c.hsr = dumpHSR{Path: f.HSR.Path, SeqNr: f.HSR.SeqNr, LSDUOK: f.HSR.LSDUOK}
		l.HSR = &c.hsr
	}
	l.APPID = appidString(f.APPID)
	l.Length, l.Simulate, l.NoASDU = f.Length, f.Simulate, f.NoASDU
	l.PRP = nil
	if f.PRP.Present {
		c.prp = dumpPRP{
			LAN:    lanString(f.PRP.LanID),
			SeqNr:  f.PRP.SeqNr,
			LSDU:   f.PRP.LSDUSize,
			LSDUOK: f.PRP.LSDUOK,
			PRP0:   f.PRP.PRP0,
		}
		l.PRP = &c.prp
	}

	l.ASDU = l.ASDU[:0]
	for i := range f.ASDUs {
		a := &f.ASDUs[i]
		l.ASDU = append(l.ASDU, dumpASDU{
			SvID:     string(a.SvID),
			SmpCnt:   a.SmpCnt,
			ConfRev:  a.ConfRev,
			SmpSynch: a.SmpSynch,
			Channels: len(a.SeqData) / channelSize,
			Valid:    a.Valid,
		})
	}
	l.Problems = l.Problems[:0]
	for p := range decode.Problem(8) {
		if f.Problems.Has(p) {
			l.Problems = append(l.Problems, p.Code())
		}
	}
}

// Шестнадцатеричные цифры: MAC — строчные, как в Wireshark; APPID и LanId —
// прописные.
const (
	hexDigits = "0123456789abcdef"
	hexUpper  = "0123456789ABCDEF"
)

// lanString возвращает LanId одной шестнадцатеричной цифрой ("A", "B", …)
// без аллокации.
func lanString(id uint8) string {
	id &= 0xF
	return hexUpper[id : id+1]
}

// macString форматирует MAC как 01:0c:cd:04:00:00.
func macString(m [6]byte) string {
	var b [17]byte
	for i, v := range m {
		if i > 0 {
			b[3*i-1] = ':'
		}
		b[3*i], b[3*i+1] = hexDigits[v>>4], hexDigits[v&0xF]
	}
	return string(b[:])
}

// appidString форматирует APPID как 0x4000.
func appidString(v uint16) string {
	b := [6]byte{'0', 'x', hexUpper[v>>12], hexUpper[v>>8&0xF], hexUpper[v>>4&0xF], hexUpper[v&0xF]}
	return string(b[:])
}
