package capture

import (
	"fmt"
	"math/bits"
)

// Типы блоков и коды опций pcapng (draft-ietf-opsawg-pcapng).
const (
	blockSHB = 0x0A0D0D0A // Section Header
	blockIDB = 0x00000001 // Interface Description
	blockOPB = 0x00000002 // Packet (устаревший)
	blockSPB = 0x00000003 // Simple Packet
	blockEPB = 0x00000006 // Enhanced Packet

	byteOrderMagic = 0x1A2B3C4D

	optEnd      = 0
	optEPBFlags = 2  // epb_flags / pack_flags: биты 5–8 — длина FCS в октетах
	optTSResol  = 9  // if_tsresol
	optFCSLen   = 13 // if_fcslen
	optTSOffset = 14 // if_tsoffset, секунды

	blockMinLen = 12 // тип + длина + хвостовая длина
	shbMinLen   = 28
	pktHdrLen   = 20 // поля EPB/OPB до данных кадра

	defaultTSResol = 6 // мкс, если if_tsresol нет

	// maxDecimalExp — наибольший десятичный показатель if_tsresol,
	// при котором 10^(exp−9) помещается в uint64.
	maxDecimalExp = 28
)

// ngIface — интерфейс секции pcapng.
type ngIface struct {
	linkType uint16
	snapLen  uint32
	fcsLen   int
	binExp   uint8  // показатель степени двойки (если binary)
	binary   bool   // if_tsresol — степень двойки
	mul      int64  // десятичное разрешение: ts × mul (exp ≤ 9)
	div      uint64 // десятичное разрешение: ts / div (exp > 9)
	offset   int64  // if_tsoffset, нс
}

// ns переводит метку интерфейса в нс Unix.
func (i *ngIface) ns(ts uint64) int64 {
	if !i.binary {
		if i.div > 0 {
			return int64(ts/i.div) + i.offset //nolint:gosec // метка < 2^63 нс
		}
		return int64(ts)*i.mul + i.offset //nolint:gosec // метка < 2^63 нс
	}
	k := uint(i.binExp)
	var sec, frac uint64
	if k < 64 {
		sec, frac = ts>>k, ts&(1<<k-1)
	} else {
		frac = ts
	}
	// frac × 1e9 / 2^k в 128 битах, чтобы не переполниться при k > 34
	hi, lo := bits.Mul64(frac, 1e9)
	var fracNs uint64
	switch {
	case k == 0:
	case k < 64:
		fracNs = hi<<(64-k) | lo>>k
	default:
		fracNs = hi >> (k - 64)
	}
	return int64(sec)*1e9 + int64(fracNs) + i.offset //nolint:gosec // метка < 2^63 нс
}

// setResol разбирает if_tsresol.
func (i *ngIface) setResol(v uint8) bool {
	if v&0x80 != 0 {
		i.binary, i.binExp = true, v&0x7F
		return true
	}
	i.binary = false
	switch {
	case v > maxDecimalExp:
		return false
	case v <= 9:
		i.mul, i.div = pow10(9-v), 0
	default:
		i.mul, i.div = 0, uint64(pow10(v-9)) //nolint:gosec // 10^(v-9) > 0
	}
	return true
}

func pow10(n uint8) int64 {
	p := int64(1)
	for range n {
		p *= 10
	}
	return p
}

// readSHB читает Section Header Block: порядок байт секции по BOM,
// сброс списка интерфейсов. first — заголовок файла (ошибки ErrBadHeader).
func (r *Reader) readSHB(first bool) error {
	bad := func(what string) error {
		if first {
			return fmt.Errorf("%w: %s", ErrBadHeader, what)
		}
		return &FrameError{Num: r.num + 1, Err: fmt.Errorf("%w: %s", ErrBadRecord, what)}
	}
	h, err := r.peek(blockMinLen)
	if err != nil {
		if first {
			return headerErr(err, "обрезан заголовок секции pcapng")
		}
		return r.recErr(err, -1)
	}
	switch {
	case byteOrder(false).u32(h[8:]) == byteOrderMagic:
		r.order = false
	case byteOrder(true).u32(h[8:]) == byteOrderMagic:
		r.order = true
	default:
		return bad("неизвестный порядок байт секции pcapng")
	}
	blen := r.order.u32(h[4:])
	if blen < shbMinLen || blen%4 != 0 || blen > maxRecordLen {
		return bad(fmt.Sprintf("длина SHB %d", blen))
	}
	blk, err := r.take(int(blen))
	if err != nil {
		if first {
			return headerErr(err, "обрезан заголовок секции pcapng")
		}
		return r.recErr(err, -1)
	}
	if r.order.u32(blk[blen-4:]) != blen {
		return bad("длины SHB не совпадают")
	}
	if major := r.order.u16(blk[12:]); major != 1 {
		return bad(fmt.Sprintf("версия pcapng %d", major))
	}
	r.ifaces = r.ifaces[:0]
	r.sections++
	return nil
}

// nextNg читает блок pcapng; ok = true — в f выдан кадр Ethernet.
func (r *Reader) nextNg(f *Frame) (ok bool, err error) {
	h, err := r.peek(8)
	if err != nil {
		return false, r.recErr(err, len(h))
	}
	if byteOrder(false).u32(h) == blockSHB {
		return false, r.readSHB(false)
	}
	blen := r.order.u32(h[4:])
	if blen < blockMinLen || blen%4 != 0 || blen > maxRecordLen {
		return false, r.badRecord()
	}
	blk, err := r.take(int(blen))
	if err != nil {
		return false, r.recErr(err, -1)
	}
	if r.order.u32(blk[blen-4:]) != blen {
		return false, r.badRecord()
	}
	body := blk[8 : blen-4]
	switch r.order.u32(h) {
	case blockIDB:
		return false, r.parseIDB(body)
	case blockEPB:
		return r.parsePacket(f, body, false)
	case blockOPB:
		return r.parsePacket(f, body, true)
	case blockSPB:
		return r.parseSPB(f, body)
	default:
		return false, nil // прочие блоки (статистика, имена, …) пропускаются
	}
}

func (r *Reader) parseIDB(body []byte) error {
	if len(body) < 8 {
		return r.badRecord()
	}
	ifc := ngIface{
		linkType: r.order.u16(body),
		snapLen:  r.order.u32(body[4:]),
		fcsLen:   FCSUnknown,
	}
	ifc.setResol(defaultTSResol)
	opts := body[8:]
	for len(opts) > 0 {
		code, val, rest, ok := r.nextOpt(opts)
		if !ok {
			return r.badRecord()
		}
		opts = rest
		switch code {
		case optEnd:
			opts = nil
		case optTSResol:
			if len(val) < 1 || !ifc.setResol(val[0]) {
				return r.badRecord()
			}
		case optFCSLen:
			if len(val) >= 1 {
				ifc.fcsLen = int(val[0])
			}
		case optTSOffset:
			if len(val) >= 8 {
				ifc.offset = int64(r.order.u64(val)) * 1e9 //nolint:gosec // смещение в секундах со знаком
			}
		}
	}
	r.ifaces = append(r.ifaces, ifc)
	return nil
}

// nextOpt выделяет опцию из b: код, значение и остаток после выравнивания.
func (r *Reader) nextOpt(b []byte) (code uint16, val, rest []byte, ok bool) {
	if len(b) < 4 {
		return 0, nil, nil, false
	}
	code = r.order.u16(b)
	n := int(r.order.u16(b[2:]))
	end := 4 + (n+3)&^3
	if end > len(b) {
		return 0, nil, nil, false
	}
	return code, b[4 : 4+n], b[end:], true
}

// parsePacket разбирает EPB или устаревший Packet Block (obsolete).
func (r *Reader) parsePacket(f *Frame, body []byte, obsolete bool) (bool, error) {
	if len(body) < pktHdrLen {
		return false, r.badRecord()
	}
	var id uint32
	if obsolete {
		id = uint32(r.order.u16(body))
	} else {
		id = r.order.u32(body)
	}
	caplen := r.order.u32(body[12:])
	if uint64(caplen) > uint64(len(body)-pktHdrLen) || id >= uint32(len(r.ifaces)) { //nolint:gosec // len ≤ maxRecordLen
		return false, r.badRecord()
	}
	r.num++
	ifc := &r.ifaces[id]
	if ifc.linkType != LinkTypeEthernet {
		r.stats.Skipped++
		return false, nil
	}
	end := pktHdrLen + int(caplen)
	fcs := ifc.fcsLen
	if v := r.packetFCS(body[(end+3)&^3:]); v > 0 {
		fcs = v
	}
	ts := uint64(r.order.u32(body[4:]))<<32 | uint64(r.order.u32(body[8:]))
	*f = Frame{
		Num:     r.num,
		TS:      ifc.ns(ts),
		Data:    body[pktHdrLen:end],
		OrigLen: int(r.order.u32(body[16:])),
		FCSLen:  fcs,
		Iface:   int(id),
	}
	return true, nil
}

// packetFCS возвращает длину FCS из epb_flags (0 — не указана).
func (r *Reader) packetFCS(opts []byte) int {
	for len(opts) > 0 {
		code, val, rest, ok := r.nextOpt(opts)
		if !ok || code == optEnd {
			return 0
		}
		if code == optEPBFlags && len(val) >= 4 {
			return int(r.order.u32(val)>>5) & 0xF
		}
		opts = rest
	}
	return 0
}

// parseSPB разбирает Simple Packet Block: интерфейс 0, метки времени нет.
func (r *Reader) parseSPB(f *Frame, body []byte) (bool, error) {
	if len(body) < 4 || len(r.ifaces) == 0 {
		return false, r.badRecord()
	}
	r.num++
	ifc := &r.ifaces[0]
	if ifc.linkType != LinkTypeEthernet {
		r.stats.Skipped++
		return false, nil
	}
	orig := int(r.order.u32(body))
	caplen := min(orig, len(body)-4)
	if ifc.snapLen > 0 {
		caplen = min(caplen, int(ifc.snapLen))
	}
	*f = Frame{
		Num:     r.num,
		Data:    body[4 : 4+caplen],
		OrigLen: orig,
		FCSLen:  ifc.fcsLen,
	}
	return true, nil
}
