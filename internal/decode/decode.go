package decode

// Decode разбирает кадр Ethernet data в f без аллокаций (после прогрева
// ёмкости f.ASDUs). Возвращает ErrNotSV для кадров с другим EtherType
// и ErrShort для обрезанных заголовков. Нарушения формата SV — в f.Problems.
//
// Правила: граница PDU по Length [05, 1.1, 12.2 п. 1]; трейлер PRP-1
// в последних 6 байтах, затем без 4 байт FCS [05, 6.1]; BER TLV savPdu,
// seqASDU, ASDU с фиксированными размерами полей [05, 1.2].
func (f *Frame) Decode(data []byte) error {
	panic("decode: Decode не реализован")
}
