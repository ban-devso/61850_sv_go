package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// got — сводка прочитанного кадра для сравнения.
type got struct {
	num    uint64
	ts     int64
	data   []byte
	orig   int
	fcsLen int
	iface  int
}

// readAll читает все кадры; err — первая ошибка, отличная от io.EOF.
func readAll(t *testing.T, src Source) ([]got, error) {
	t.Helper()
	var (
		res []got
		f   Frame
	)
	for {
		err := src.Next(&f)
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return res, err
		}
		res = append(res, got{
			num: f.Num, ts: f.TS, data: bytes.Clone(f.Data),
			orig: f.OrigLen, fcsLen: f.FCSLen, iface: f.Iface,
		})
	}
}

func checkFrames(t *testing.T, gotFr, want []got) {
	t.Helper()
	if len(gotFr) != len(want) {
		t.Fatalf("кадров %d, ожидалось %d: %+v", len(gotFr), len(want), gotFr)
	}
	for i := range want {
		g, w := gotFr[i], want[i]
		if g.num != w.num || g.ts != w.ts || g.orig != w.orig ||
			g.fcsLen != w.fcsLen || g.iface != w.iface || !bytes.Equal(g.data, w.data) {
			t.Errorf("кадр %d:\n получено %+v\n ожидалось %+v", i, g, w)
		}
	}
}

func TestReaderPcap(t *testing.T) {
	d1 := frameBytes(60, 1)
	d2 := frameBytes(100, 7)
	const sec = 1667000000
	be, le := binary.BigEndian, binary.LittleEndian

	tests := []struct {
		name  string
		order ord
		nano  bool
		link  uint32
		fcs   int
	}{
		{name: "LE мкс", order: le, link: 1, fcs: FCSUnknown},
		{name: "BE мкс", order: be, link: 1, fcs: FCSUnknown},
		{name: "LE нс", order: le, nano: true, link: 1, fcs: FCSUnknown},
		{name: "BE нс", order: be, nano: true, link: 1, fcs: FCSUnknown},
		// бит 28 F, биты 29–31 — длина FCS в 16-битных словах (2 слова = 4 байта)
		{name: "LE нс, FCS 4", order: le, nano: true, link: 1 | 1<<28 | 2<<29, fcs: 4},
		{name: "BE мкс, FCS 0", order: be, link: 1 | 1<<28, fcs: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var frac1, frac2 uint32 = 250, 999
			mul := int64(1000)
			if tt.nano {
				frac1, frac2, mul = 250_000_123, 999_999_999, 1
			}
			file := pcapFile(tt.order, tt.nano, tt.link,
				pcapRec{sec: sec, frac: frac1, data: d1},
				pcapRec{sec: sec + 1, frac: frac2, data: d2, orig: 1514},
			)
			r, err := NewReader(bytes.NewReader(file))
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			fr, err := readAll(t, r)
			if err != nil {
				t.Fatalf("чтение: %v", err)
			}
			checkFrames(t, fr, []got{
				{num: 1, ts: sec*1e9 + int64(frac1)*mul, data: d1, orig: 60, fcsLen: tt.fcs},
				{num: 2, ts: (sec+1)*1e9 + int64(frac2)*mul, data: d2, orig: 1514, fcsLen: tt.fcs},
			})
			st := r.Stats()
			if st.Frames != 2 || st.Skipped != 0 || st.BytesRead != int64(len(file)) {
				t.Errorf("Stats = %+v, файл %d байт", st, len(file))
			}
		})
	}
}

func TestReaderPcapNonEthernetSkipped(t *testing.T) {
	// linktype 105 (802.11): все кадры пропускаются, но считаются
	file := pcapFile(binary.LittleEndian, false, 105,
		pcapRec{sec: 1, data: frameBytes(20, 0)},
		pcapRec{sec: 2, data: frameBytes(20, 0)},
	)
	r, err := NewReader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	fr, err := readAll(t, r)
	if err != nil || len(fr) != 0 {
		t.Fatalf("кадры %v, ошибка %v", fr, err)
	}
	if st := r.Stats(); st.Skipped != 2 || st.Frames != 0 {
		t.Errorf("Stats = %+v", st)
	}
}

func TestReaderPcapgoFiles(t *testing.T) {
	d := frameBytes(100, 3)
	ts := time.Unix(1667000000, 123456789)
	ci := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(d), Length: len(d)}

	t.Run("pcapgo.Writer мкс", func(t *testing.T) {
		var buf bytes.Buffer
		w := pcapgo.NewWriter(&buf)
		mustNil(t, w.WriteFileHeader(262144, layers.LinkTypeEthernet))
		mustNil(t, w.WritePacket(ci, d))
		mustNil(t, w.WritePacket(ci, d))
		fr := mustRead(t, buf.Bytes())
		checkFrames(t, fr, []got{
			{num: 1, ts: ts.UnixNano() / 1000 * 1000, data: d, orig: 100, fcsLen: FCSUnknown},
			{num: 2, ts: ts.UnixNano() / 1000 * 1000, data: d, orig: 100, fcsLen: FCSUnknown},
		})
	})
	t.Run("pcapgo.Writer нс", func(t *testing.T) {
		var buf bytes.Buffer
		w := pcapgo.NewWriterNanos(&buf)
		mustNil(t, w.WriteFileHeader(262144, layers.LinkTypeEthernet))
		mustNil(t, w.WritePacket(ci, d))
		fr := mustRead(t, buf.Bytes())
		checkFrames(t, fr, []got{
			{num: 1, ts: ts.UnixNano(), data: d, orig: 100, fcsLen: FCSUnknown},
		})
	})
	t.Run("pcapgo.NgWriter два интерфейса", func(t *testing.T) {
		var buf bytes.Buffer
		w, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
		mustNil(t, err)
		id, err := w.AddInterface(pcapgo.NgInterface{LinkType: layers.LinkTypeRaw})
		mustNil(t, err)
		mustNil(t, w.WritePacket(ci, d))
		ci2 := ci
		ci2.InterfaceIndex = id
		mustNil(t, w.WritePacket(ci2, d))
		mustNil(t, w.WritePacket(ci, d))
		mustNil(t, w.Flush())
		fr := mustRead(t, buf.Bytes())
		checkFrames(t, fr, []got{
			{num: 1, ts: ts.UnixNano(), data: d, orig: 100, fcsLen: FCSUnknown},
			{num: 3, ts: ts.UnixNano(), data: d, orig: 100, fcsLen: FCSUnknown},
		})
	})
}

func TestReaderPcapng(t *testing.T) {
	d1, d2, d3 := frameBytes(61, 1), frameBytes(100, 2), frameBytes(1, 3)
	for _, order := range []ord{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			ng := newNg(order).shb().
				// 0: Ethernet, мкс по умолчанию, FCS неизвестен
				idb(1).
				// 1: Ethernet, 2^-10 с, FCS 4 байта
				idb(1, optU8(optTSResol, 0x80|10), optU8(optFCSLen, 4)).
				// 2: не Ethernet, нс
				idb(101, optU8(optTSResol, 9)).
				// 3: Ethernet, 10^-3 с, смещение +100 с
				idb(1, optU8(optTSResol, 3), ngOpt{code: optTSOffset, val: order.AppendUint64(nil, 100)})
			flags0 := ngOpt{code: 2, val: order.AppendUint32(nil, 0)}
			ng.epb(0, 1_500_000, d1) // 1
			ng.epb(2, 7, d2)         // 2 — пропуск
			ng.epb(1, 3<<10|512, d2) // 3: 3,5 с
			ng.block(0xDEAD, []byte{1, 2, 3, 4})
			ng.epb(3, 2500, d3)      // 4: 2,5 с + 100 с
			ng.epb(1, 5, d1, flags0) // 5: epb_flags без FCS — берётся if_fcslen
			ng.spb(d3)               // 6: SPB → интерфейс 0

			r, err := NewReader(bytes.NewReader(ng.bytes()))
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			fr, err := readAll(t, r)
			if err != nil {
				t.Fatalf("чтение: %v", err)
			}
			checkFrames(t, fr, []got{
				{num: 1, ts: 1_500_000_000, data: d1, orig: 71, fcsLen: FCSUnknown},
				{num: 3, ts: 3_500_000_000, data: d2, orig: 110, fcsLen: 4, iface: 1},
				{num: 4, ts: 102_500_000_000, data: d3, orig: 11, fcsLen: FCSUnknown, iface: 3},
				{num: 5, ts: int64(5e9) / 1024, data: d1, orig: 71, fcsLen: 4, iface: 1},
				{num: 6, ts: 0, data: d3, orig: 1, fcsLen: FCSUnknown},
			})
			st := r.Stats()
			if st.Frames != 5 || st.Skipped != 1 || st.BytesRead != int64(len(ng.bytes())) {
				t.Errorf("Stats = %+v, файл %d", st, len(ng.bytes()))
			}
		})
	}
}

func TestReaderPcapngEPBFlagsFCS(t *testing.T) {
	le := binary.LittleEndian
	d := frameBytes(64, 0)
	// epb_flags: биты 5–8 — длина FCS в октетах
	ng := newNg(le).shb().idb(1).epb(0, 1, d, ngOpt{code: 2, val: le.AppendUint32(nil, 4<<5)})
	fr := mustRead(t, ng.bytes())
	if len(fr) != 1 || fr[0].fcsLen != 4 {
		t.Fatalf("кадры %+v", fr)
	}
}

func TestReaderPcapngSections(t *testing.T) {
	// вторая секция другого порядка байт со своими интерфейсами
	d := frameBytes(40, 9)
	a := newNg(binary.LittleEndian).shb().idb(1).idb(1).epb(1, 1, d)
	b := newNg(binary.BigEndian).shb().idb(1, optU8(optTSResol, 9)).epb(0, 5, d)
	fr := mustRead(t, append(a.bytes(), b.bytes()...))
	checkFrames(t, fr, []got{
		{num: 1, ts: 1000, data: d, orig: 50, fcsLen: FCSUnknown, iface: 1},
		{num: 2, ts: 5, data: d, orig: 50, fcsLen: FCSUnknown},
	})
}

func TestReaderTSBinaryResolution(t *testing.T) {
	tests := []struct {
		name  string
		resol uint8
		ts    uint64
		want  int64
	}{
		{name: "2^0", resol: 0x80, ts: 7, want: 7e9},
		{name: "2^-20", resol: 0x80 | 20, ts: 3<<20 | 1<<19, want: 3_500_000_000},
		{name: "2^-40", resol: 0x80 | 40, ts: 2<<40 | 1<<38, want: 2_250_000_000},
		{name: "2^-64", resol: 0x80 | 64, ts: 1 << 63, want: 500_000_000},
		{name: "10^0", resol: 0, ts: 3, want: 3e9},
		{name: "10^-12", resol: 12, ts: 1_234_567_890_123, want: 1_234_567_890},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ng := newNg(binary.LittleEndian).shb().
				idb(1, optU8(optTSResol, tt.resol)).epb(0, tt.ts, frameBytes(14, 0))
			fr := mustRead(t, ng.bytes())
			if len(fr) != 1 || fr[0].ts != tt.want {
				t.Fatalf("ts = %+v, ожидалось %d", fr, tt.want)
			}
		})
	}
}

func TestReaderTSBackwardsKeepsOrder(t *testing.T) {
	file := pcapFile(binary.LittleEndian, false, 1,
		pcapRec{sec: 10, data: frameBytes(20, 1)},
		pcapRec{sec: 9, data: frameBytes(20, 2)},
		pcapRec{sec: 11, data: frameBytes(20, 3)},
	)
	r, err := NewReader(bytes.NewReader(file))
	mustNil(t, err)
	fr, err := readAll(t, r)
	mustNil(t, err)
	ts := make([]int64, 0, len(fr))
	for _, f := range fr {
		ts = append(ts, f.ts/1e9)
	}
	if len(ts) != 3 || ts[0] != 10 || ts[1] != 9 || ts[2] != 11 {
		t.Fatalf("метки %v", ts)
	}
	if st := r.Stats(); st.Backwards != 1 {
		t.Errorf("Backwards = %d", st.Backwards)
	}
}

func TestReaderBadHeader(t *testing.T) {
	le := binary.LittleEndian
	good := pcapFile(le, false, 1)
	badVer := bytes.Clone(good)
	le.PutUint16(badVer[4:], 9)
	badBOM := newNg(le).shb().bytes()
	le.PutUint32(badBOM[8:], 0x11223344)
	badSHBLen := newNg(le).shb().bytes()
	le.PutUint32(badSHBLen[4:], 13)
	tests := []struct {
		name string
		data []byte
	}{
		{name: "пустой файл", data: nil},
		{name: "неизвестный magic", data: []byte("GIF89a..........................")},
		{name: "короткий pcap", data: good[:20]},
		{name: "версия pcap", data: badVer},
		{name: "pcapng BOM", data: badBOM},
		{name: "pcapng длина SHB", data: badSHBLen},
		{name: "короткий pcapng", data: badBOM[:10]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NewReader(bytes.NewReader(tt.data))
			if !errors.Is(err, ErrBadHeader) {
				t.Fatalf("ошибка %v, ожидалась ErrBadHeader", err)
			}
			if r != nil {
				t.Error("при ошибке Reader должен быть nil")
			}
		})
	}
}

func TestReaderTruncated(t *testing.T) {
	le := binary.LittleEndian
	pcap := pcapFile(le, false, 1,
		pcapRec{sec: 1, data: frameBytes(60, 0)},
		pcapRec{sec: 2, data: frameBytes(60, 0)},
	)
	ng := newNg(le).shb().idb(1).epb(0, 1, frameBytes(60, 0)).epb(0, 2, frameBytes(60, 0)).bytes()
	badLen := newNg(le).shb().idb(1).epb(0, 1, frameBytes(60, 0)).bytes()
	le.PutUint32(badLen[len(badLen)-4:], 999) // хвостовая длина блока не совпадает
	badIface := newNg(le).shb().idb(1).epb(5, 1, frameBytes(60, 0)).bytes()

	tests := []struct {
		name    string
		data    []byte
		wantErr error
		frames  int
	}{
		{name: "pcap: обрезаны данные", data: pcap[:len(pcap)-1], wantErr: ErrTruncated, frames: 1},
		{name: "pcap: обрезан заголовок записи", data: pcap[:24+16+60+5], wantErr: ErrTruncated, frames: 1},
		{name: "pcapng: обрезан блок", data: ng[:len(ng)-3], wantErr: ErrTruncated, frames: 1},
		{name: "pcapng: обрезан заголовок блока", data: ng[:len(ng)-90], wantErr: ErrTruncated, frames: 1},
		{name: "pcapng: длины блока не совпадают", data: badLen, wantErr: ErrBadRecord, frames: 0},
		{name: "pcapng: нет интерфейса", data: badIface, wantErr: ErrBadRecord, frames: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NewReader(bytes.NewReader(tt.data))
			mustNil(t, err)
			fr, err := readAll(t, r)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ошибка %v, ожидалась %v", err, tt.wantErr)
			}
			var fe *FrameError
			if !errors.As(err, &fe) || fe.Num != uint64(tt.frames+1) {
				t.Fatalf("ошибка %#v: ожидался *FrameError с номером %d", err, tt.frames+1)
			}
			if len(fr) != tt.frames {
				t.Errorf("кадров до ошибки %d, ожидалось %d", len(fr), tt.frames)
			}
			// повторный вызов не паникует и снова возвращает ошибку
			var f Frame
			if err := r.Next(&f); err == nil {
				t.Error("после ошибки Next вернул nil")
			}
		})
	}
}

func TestReaderLargeFrame(t *testing.T) {
	// кадр больше внутреннего буфера чтения читается через запасной буфер
	d := frameBytes(readBufSize+100, 5)
	file := pcapFile(binary.LittleEndian, true, 1,
		pcapRec{sec: 1, data: d}, pcapRec{sec: 2, data: frameBytes(10, 0)})
	fr := mustRead(t, file)
	if len(fr) != 2 || !bytes.Equal(fr[0].data, d) || fr[1].num != 2 {
		t.Fatalf("кадров %d", len(fr))
	}
}

func TestOpen(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "a.pcap")
	file := pcapFile(binary.LittleEndian, false, 1, pcapRec{sec: 1, data: frameBytes(50, 0)})
	mustNil(t, os.WriteFile(good, file, 0o600))
	f, err := Open(good)
	mustNil(t, err)
	n := 0
	mustNil(t, Each(context.Background(), f, func(*Frame) error { n++; return nil }))
	if n != 1 || f.Size() != int64(len(file)) || f.Stats().BytesRead != f.Size() {
		t.Errorf("кадров %d, размер %d, Stats %+v", n, f.Size(), f.Stats())
	}
	mustNil(t, f.Close())

	bad := filepath.Join(dir, "b.pcap")
	mustNil(t, os.WriteFile(bad, []byte("мусор"), 0o600))
	if _, err := Open(bad); !errors.Is(err, ErrBadHeader) {
		t.Errorf("ошибка %v, ожидалась ErrBadHeader", err)
	}
	if _, err := Open(filepath.Join(dir, "нет.pcap")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ошибка %v, ожидалась ErrNotExist", err)
	}
}

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, file []byte) []got {
	t.Helper()
	r, err := NewReader(bytes.NewReader(file))
	mustNil(t, err)
	fr, err := readAll(t, r)
	mustNil(t, err)
	return fr
}
