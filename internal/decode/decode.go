package decode

import (
	"encoding/binary"
	"hash/crc32"
)

// Размеры и теги кадра [05, 1.1, 1.2, 6.1, 6.2].
const (
	macHeaderLen = 14 // dst + src + EtherType
	vlanTagLen   = 4
	hsrTagLen    = 6 // Path/LSDUsize, SeqNr, вложенный EtherType
	svHeaderLen  = 8 // APPID, Length, Reserved1, Reserved2
	rctLen       = 6
	rct0Len      = 4 // RCT PRP-0: SeqNr, LanId | LSDUsize
	fcsLen       = 4

	simulateBit = 0x8000

	prpLanA = 0xA // LanId LAN A [05, 6.1]
	prpLanB = 0xB // LanId LAN B

	tagSavPdu     = 0x60
	tagNoASDU     = 0x80
	tagSecurity   = 0x81 // тег не подтверждён: пропускаются 0x81 и 0xA1 [05, 12.1]
	tagSecurityC  = 0xA1
	tagSeqASDU    = 0xA2
	tagASDU       = 0x30
	tagSvID       = 0x80
	tagDatSet     = 0x81
	tagSmpCnt     = 0x82
	tagConfRev    = 0x83
	tagRefrTm     = 0x84
	tagSmpSynch   = 0x85
	tagSmpRate    = 0x86
	tagSeqData    = 0x87
	tagSmpMod     = 0x88
	tagGmIdentity = 0x89

	maxNoASDULen = 3 // INTEGER 1..65535 с ведущим нулём
	maxBERLenLen = 3 // длинная форма длины: 0x81, 0x82, 0x83
)

// mandatoryTags — обязательные поля ASDU [05, 1.2].
const mandatoryTags = TagSet(1<<(tagSvID-0x80) | 1<<(tagSmpCnt-0x80) |
	1<<(tagConfRev-0x80) | 1<<(tagSmpSynch-0x80) | 1<<(tagSeqData-0x80))

// Decode разбирает кадр Ethernet data в f без аллокаций (после прогрева
// ёмкости f.ASDUs). Возвращает ErrNotSV для кадров с другим EtherType
// и ErrShort для обрезанных заголовков. Нарушения формата SV — в f.Problems.
//
// Правила: граница PDU по Length [05, 1.1, 12.2 п. 1]; трейлер PRP-1
// в последних 6 байтах, затем без 4 байт FCS [05, 6.1]; BER TLV savPdu,
// seqASDU, ASDU с фиксированными размерами полей [05, 1.2]. PRP-0 не
// ищется (DecodeWith).
func (f *Frame) Decode(data []byte) error {
	return f.DecodeWith(data, Options{})
}

// DecodeWith — Decode с настройками o.
func (f *Frame) DecodeWith(data []byte, o Options) error {
	*f = Frame{ASDUs: f.ASDUs[:0]}
	apduOff, hsrOff, err := f.decodeL2(data)
	if err != nil {
		return err
	}
	if len(data) < apduOff+svHeaderLen {
		return ErrShort
	}
	pduEnd, ok := f.decodeHeader(data, apduOff)
	if ok {
		f.decodeTrailer(data, pduEnd, o.PRP0)
	}
	if f.HSR.Present {
		end := len(data)
		if f.PRP.AfterFCS {
			end -= fcsLen
		}
		f.HSR.LSDUExpected = end - hsrOff
		f.HSR.LSDUOK = int(f.HSR.LSDUSize) == f.HSR.LSDUExpected
	}
	if !ok {
		f.Problems.Add(SVLengthBad)
		return nil
	}
	f.decodeSavPdu(data, apduOff+svHeaderLen, pduEnd)
	return nil
}

// decodeL2 разбирает MAC, цепочку 802.1Q/802.1ad и тег HSR. Возвращает
// смещение APPID и смещение поля Path тега HSR.
func (f *Frame) decodeL2(data []byte) (apduOff, hsrOff int, err error) {
	if len(data) < macHeaderLen {
		return 0, 0, ErrShort
	}
	copy(f.Dst[:], data[0:6])
	copy(f.Src[:], data[6:12])
	off := 12
	et := be16(data[off:])
	for et == EtherTypeVLAN || et == EtherTypeQinQ {
		if len(data) < off+vlanTagLen+2 {
			return 0, 0, ErrShort
		}
		if f.NVLAN < MaxVLAN {
			tci := be16(data[off+2:])
			f.VLANs[f.NVLAN] = VLAN{
				TPID:     et,
				Priority: byte(tci >> 13),
				DEI:      tci&0x1000 != 0,
				VID:      tci & 0x0FFF,
			}
		}
		f.NVLAN++
		off += vlanTagLen
		et = be16(data[off:])
	}
	if et == EtherTypeHSR {
		if len(data) < off+2+hsrTagLen {
			return 0, 0, ErrShort
		}
		w0 := be16(data[off+2:])
		f.HSR = HSR{
			Present:  true,
			Path:     byte(w0 >> 12),
			LSDUSize: w0 & 0x0FFF,
			SeqNr:    be16(data[off+4:]),
		}
		hsrOff = off + 2
		off += hsrTagLen
		et = be16(data[off:])
	}
	f.EtherType = et
	if et != EtherTypeSV {
		return 0, 0, ErrNotSV
	}
	return off + 2, hsrOff, nil
}

// decodeHeader разбирает заголовок SV. Возвращает конец PDU и false, если
// Length < 8 или выходит за кадр [05, 12.2 п. 1].
func (f *Frame) decodeHeader(data []byte, off int) (pduEnd int, ok bool) {
	f.APPID = be16(data[off:])
	f.Length = be16(data[off+2:])
	f.Reserved1 = be16(data[off+4:])
	f.Reserved2 = be16(data[off+6:])
	f.Simulate = f.Reserved1&simulateBit != 0
	f.PayloadLen = len(data) - off
	if f.Length < svHeaderLen || int(f.Length) > f.PayloadLen {
		return 0, false
	}
	return off + int(f.Length), true
}

// decodeTrailer ищет RCT PRP-1 в последних 6 байтах, затем без 4 байт FCS
// [05, 6.1, 12.2 п. 2]; при prp0 и без PRP-1 — трейлер PRP-0 (prp0Trailer).
func (f *Frame) decodeTrailer(data []byte, pduEnd int, prp0 bool) {
	switch {
	case f.findPRP(data, len(data), pduEnd):
	case f.findPRP(data, len(data)-fcsLen, pduEnd):
		f.PRP.AfterFCS = true
	case prp0:
		f.prp0Trailer(data, pduEnd)
	}
}

// prp0Trailer ищет трейлер PRP-0 эвристикой Wireshark [05, 6.1 п. 2–3].
//
// Wireshark сканирует хвост дважды: до конца кадра и без 4 байт FCS
// [11, стр. 852–917]. Второй проход ничего не добавляет: условие
// LSDUsize = lsdu − i сдвигается вместе с концом, и трейлер перед FCS
// первый проход находит при i + 4. Здесь FCS распознаётся по CRC32:
//   - верный FCS — трейлер ищется только перед ним (AfterFCS). Иначе CRC
//     со случайным словом 0xA…/0xB… нужного размера (вероятность 2/65536
//     на кадр, раз в несколько секунд потока 4000 кадров/с) давал бы
//     ложный PRP-0;
//   - FCS нет или он неверный — хвост сканируется до конца кадра, байты
//     после трейлера считаются паддингом (PadAfter).
//
// PRP-1 (с FCS и без) проверяется раньше PRP-0; в Wireshark PRP-1 на каждом
// проходе перекрывает PRP-0 того же прохода [10, стр. 81–111].
func (f *Frame) prp0Trailer(data []byte, pduEnd int) {
	end, afterFCS := len(data), false
	if hasFCS(data, pduEnd) {
		end, afterFCS = end-fcsLen, true
	}
	if f.findPRP0(data, end, pduEnd) {
		f.PRP.AfterFCS = afterFCS
	}
}

// hasFCS сообщает, что после конца PDU есть 4 байта и они — CRC32 Ethernet
// кадра (передаётся младшим байтом вперёд).
func hasFCS(data []byte, pduEnd int) bool {
	n := len(data) - fcsLen
	return n >= pduEnd && crc32.ChecksumIEEE(data[:n]) == binary.LittleEndian.Uint32(data[n:])
}

// findPRP проверяет RCT, оканчивающийся в end. RCT целиком лежит после
// конца PDU.
func (f *Frame) findPRP(data []byte, end, pduEnd int) bool {
	if end-rctLen < pduEnd || be16(data[end-2:]) != PRPSuffix {
		return false
	}
	w := be16(data[end-4:])
	// LanId — старший полубайт, а не весь байт (дефект C4 [03]).
	f.PRP = PRP{
		Present:      true,
		SeqNr:        be16(data[end-rctLen:]),
		LanID:        byte(w >> 12),
		LSDUSize:     w & 0x0FFF,
		LSDUExpected: end - macHeaderLen - vlanTagLen*f.NVLAN,
	}
	f.PRP.LSDUOK = int(f.PRP.LSDUSize) == f.PRP.LSDUExpected
	if !f.PRP.LSDUOK {
		f.Problems.Add(PRPLSDUBad)
	}
	return true
}

// findPRP0 ищет RCT PRP-0 (SeqNr(16), LanId(4), LSDUsize(12)) в data[pduEnd:end]
// эвристикой Wireshark [05, 6.1 п. 2], [10, стр. 81–111]: трейлер
// оканчивается в end − i, i = 0, 1, … (паддинг после RCT), и принимается,
// если LanId ∈ {A, B} и LSDUsize = end − i − 14 − 4·nVLAN — число байт от
// EtherType до конца трейлера без VLAN. Первое совпадение с конца
// выигрывает. Трейлер целиком лежит после конца PDU.
func (f *Frame) findPRP0(data []byte, end, pduEnd int) bool {
	lsdu := end - macHeaderLen - vlanTagLen*f.NVLAN
	for i := 0; end-i-rct0Len >= pduEnd; i++ {
		w := be16(data[end-i-2:])
		lan := byte(w >> 12)
		if (lan != prpLanA && lan != prpLanB) || int(w&0x0FFF) != lsdu-i {
			continue
		}
		f.PRP = PRP{
			Present:      true,
			PRP0:         true,
			SeqNr:        be16(data[end-i-rct0Len:]),
			LanID:        lan,
			LSDUSize:     w & 0x0FFF,
			LSDUExpected: lsdu - i,
			LSDUOK:       true,
			PadAfter:     i,
		}
		return true
	}
	return false
}

// decodeSavPdu разбирает savPdu в data[off:end]. Нарушение структуры BER
// на уровне savPdu и seqASDU отмечается как SVLengthBad.
func (f *Frame) decodeSavPdu(data []byte, off, end int) {
	tag, vOff, vEnd, ok := tlvAt(data, off, end)
	if !ok || tag != tagSavPdu {
		f.Problems.Add(SVLengthBad)
		return
	}
	hasSeq := false
	for p := vOff; p < vEnd; {
		tag, v, e, ok := tlvAt(data, p, vEnd)
		if !ok {
			f.Problems.Add(SVLengthBad)
			return
		}
		switch tag {
		case tagNoASDU:
			f.NoASDU = uintBE(data[v:e])
		case tagSecurity, tagSecurityC:
			f.HasSecurity = true
		case tagSeqASDU:
			hasSeq = true
			if !f.decodeSeqASDU(data, v, e) {
				f.Problems.Add(SVLengthBad)
				return
			}
		default:
			f.UnknownTags++
		}
		p = e
	}
	if !hasSeq {
		f.Problems.Add(SVLengthBad)
		return
	}
	if f.NoASDU != len(f.ASDUs) {
		f.Problems.Add(NoASDUMismatch)
	}
}

// decodeSeqASDU разбирает элементы 0x30 в data[off:end]. Возвращает false
// при выходе TLV за границу seqASDU.
func (f *Frame) decodeSeqASDU(data []byte, off, end int) bool {
	for p := off; p < end; {
		tag, v, e, ok := tlvAt(data, p, end)
		if !ok {
			return false
		}
		if tag == tagASDU {
			f.ASDUs = append(f.ASDUs, ASDU{})
			f.decodeASDU(&f.ASDUs[len(f.ASDUs)-1], data, v, e)
		} else {
			f.UnknownTags++
		}
		p = e
	}
	return true
}

// decodeASDU разбирает поля ASDU в data[off:end].
func (f *Frame) decodeASDU(a *ASDU, data []byte, off, end int) {
	a.Valid = true
	berOK := true
	for p := off; p < end; {
		tag, v, e, ok := tlvAt(data, p, end)
		if !ok {
			berOK = false
			break
		}
		a.Tags.Add(tag)
		if !a.setField(tag, data[v:e:e]) {
			a.Unknown++
			f.UnknownTags++
		}
		p = e
	}
	if !berOK {
		a.Valid = false
	} else if missing := mandatoryTags &^ a.Tags; missing != 0 {
		// Отсутствие обязательного поля — нарушение размера с длиной 0.
		a.badSize(firstTag(missing), 0)
	}
	if a.BadTag != 0 {
		f.Problems.Add(ASDUFieldSize)
	}
}

// firstTag возвращает наименьший тег непустого набора.
func firstTag(t TagSet) byte {
	tag := byte(0x80)
	for ; t&1 == 0; t >>= 1 {
		tag++
	}
	return tag
}

// setField записывает значение поля ASDU. Возвращает false для
// незнакомого тега.
func (a *ASDU) setField(tag byte, v []byte) bool {
	switch tag {
	case tagSvID:
		a.SvID = v
	case tagDatSet:
		a.DatSet = v
	case tagSeqData:
		a.SeqData = v
	case tagSmpCnt:
		if a.fixed(tag, v, 2) {
			a.SmpCnt = be16(v)
		}
	case tagConfRev:
		if a.fixed(tag, v, 4) {
			a.ConfRev = binary.BigEndian.Uint32(v)
		}
	case tagRefrTm:
		if a.fixed(tag, v, 8) {
			a.RefrTm = v
		}
	case tagSmpSynch:
		if a.fixed(tag, v, 1) {
			a.SmpSynch = v[0]
		}
	case tagSmpRate:
		if a.fixed(tag, v, 2) {
			a.SmpRate = be16(v)
		}
	case tagSmpMod:
		a.setSmpMod(v)
	case tagGmIdentity:
		if a.fixed(tag, v, 8) {
			a.GmIdentity = v
		}
	default:
		return false
	}
	return true
}

// setSmpMod принимает 1 или 2 байта [02, 3.1 п. 6], [05, 1.2].
func (a *ASDU) setSmpMod(v []byte) {
	switch len(v) {
	case 1:
		a.SmpMod, a.SmpModLen = uint16(v[0]), 1
	case 2:
		a.SmpMod, a.SmpModLen = be16(v), 2
	default:
		a.badSize(tagSmpMod, len(v))
	}
}

// fixed проверяет размер поля фиксированной длины [05, 1.2].
func (a *ASDU) fixed(tag byte, v []byte, size int) bool {
	if len(v) == size {
		return true
	}
	a.badSize(tag, len(v))
	return false
}

// badSize помечает ASDU невалидным и запоминает первое нарушение.
func (a *ASDU) badSize(tag byte, n int) {
	a.Valid = false
	if a.BadTag == 0 {
		a.BadTag, a.BadLen = tag, n
	}
}

// tlvAt читает заголовок TLV в data[off:end] (end ≤ len(data)): тег,
// начало и конец значения. ok = false, если заголовок или значение
// выходят за end или форма длины не поддерживается.
func tlvAt(data []byte, off, end int) (tag byte, vOff, vEnd int, ok bool) {
	if off+2 > end {
		return 0, 0, 0, false
	}
	tag = data[off]
	n := int(data[off+1])
	vOff = off + 2
	if n >= 0x80 {
		k := n & 0x7F
		if k == 0 || k > maxBERLenLen || vOff+k > end {
			return 0, 0, 0, false
		}
		n = 0
		for _, b := range data[vOff : vOff+k] {
			n = n<<8 | int(b)
		}
		vOff += k
	}
	vEnd = vOff + n
	if vEnd > end {
		return 0, 0, 0, false
	}
	return tag, vOff, vEnd, true
}

// uintBE возвращает беззнаковое значение 1–3 байт; иначе 0 (noASDU
// неверной длины даёт NOASDU_MISMATCH).
func uintBE(v []byte) int {
	if len(v) == 0 || len(v) > maxNoASDULen {
		return 0
	}
	n := 0
	for _, b := range v {
		n = n<<8 | int(b)
	}
	return n
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
