package capture

import (
	"encoding/binary"
)

// Сборщики тестовых дампов байтами — для вариантов, которые pcapgo
// записать не умеет (big-endian, FCS-биты, свой if_tsresol, порча).

// ord — порядок байт с методами чтения и дописывания.
type ord interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

// pcapRec — запись классического pcap.
type pcapRec struct {
	sec, frac uint32 // секунды и доли (мкс или нс — по magic)
	data      []byte
	orig      uint32 // 0 — len(data)
}

// pcapFile собирает классический pcap.
func pcapFile(order ord, nano bool, linkField uint32, recs ...pcapRec) []byte {
	b := make([]byte, 24)
	magic := uint32(magicMicro)
	if nano {
		magic = magicNano
	}
	order.PutUint32(b[0:], magic)
	order.PutUint16(b[4:], 2)
	order.PutUint16(b[6:], 4)
	order.PutUint32(b[16:], 262144)
	order.PutUint32(b[20:], linkField)
	for _, r := range recs {
		orig := r.orig
		if orig == 0 {
			orig = uint32(len(r.data))
		}
		b = order.AppendUint32(b, r.sec)
		b = order.AppendUint32(b, r.frac)
		b = order.AppendUint32(b, uint32(len(r.data)))
		b = order.AppendUint32(b, orig)
		b = append(b, r.data...)
	}
	return b
}

// ngBuf собирает pcapng блок за блоком.
type ngBuf struct {
	order ord
	b     []byte
}

// ngOpt — опция pcapng.
type ngOpt struct {
	code uint16
	val  []byte
}

func appendOpts(order ord, b []byte, opts []ngOpt) []byte {
	if len(opts) == 0 {
		return b
	}
	for _, o := range opts {
		b = order.AppendUint16(b, o.code)
		b = order.AppendUint16(b, uint16(len(o.val)))
		b = append(b, o.val...)
		b = pad4(b)
	}
	return order.AppendUint32(b, 0) // opt_endofopt
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// block добавляет блок с заданным телом (длины считает сам).
func (n *ngBuf) block(typ uint32, body []byte) *ngBuf {
	body = pad4(body)
	total := uint32(12 + len(body))
	n.b = n.order.AppendUint32(n.b, typ)
	n.b = n.order.AppendUint32(n.b, total)
	n.b = append(n.b, body...)
	n.b = n.order.AppendUint32(n.b, total)
	return n
}

func (n *ngBuf) shb() *ngBuf {
	var body []byte
	body = n.order.AppendUint32(body, byteOrderMagic)
	body = n.order.AppendUint16(body, 1)
	body = n.order.AppendUint16(body, 0)
	body = n.order.AppendUint64(body, ^uint64(0)) // длина секции неизвестна
	return n.block(blockSHB, body)
}

func (n *ngBuf) idb(linkType uint16, opts ...ngOpt) *ngBuf {
	var body []byte
	body = n.order.AppendUint16(body, linkType)
	body = n.order.AppendUint16(body, 0)
	body = n.order.AppendUint32(body, 262144)
	body = appendOpts(n.order, body, opts)
	return n.block(blockIDB, body)
}

func (n *ngBuf) epb(iface uint32, ts uint64, data []byte, opts ...ngOpt) *ngBuf {
	var body []byte
	body = n.order.AppendUint32(body, iface)
	body = n.order.AppendUint32(body, uint32(ts>>32))
	body = n.order.AppendUint32(body, uint32(ts))
	body = n.order.AppendUint32(body, uint32(len(data)))
	body = n.order.AppendUint32(body, uint32(len(data))+10)
	body = append(body, data...)
	body = pad4(body)
	body = appendOpts(n.order, body, opts)
	return n.block(blockEPB, body)
}

func (n *ngBuf) spb(data []byte) *ngBuf {
	var body []byte
	body = n.order.AppendUint32(body, uint32(len(data)))
	body = append(body, data...)
	return n.block(blockSPB, body)
}

func (n *ngBuf) bytes() []byte { return n.b }

func newNg(order ord) *ngBuf { return &ngBuf{order: order} }

func optU8(code uint16, v uint8) ngOpt { return ngOpt{code: code, val: []byte{v}} }

// frameBytes — кадр заданной длины с узнаваемым содержимым.
func frameBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}
