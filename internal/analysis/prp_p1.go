package analysis

// Группа «PRP P1» [02, 3.4 P1], [PLAN, уточнения п. 8, 17, 19]:
// PRP_DUP_LEAK, PRP_WRONG_LAN, PRP_LSDU_BAD. Роль файла — iface.go. Файл
// принадлежит группе.
//
//   - PRP_DUP_LEAK (W) — дубль smpCnt в файле выхода LRE (роль RoleLRE,
//     кадры без RCT): LRE должен был отбросить вторую копию [05, 11.2].
//     Одно явление — одно событие: вместо DUPLICATE, а не вместе с ним
//     (dupCode для группы «счётчик»). В остальных файлах, и в файле LRE
//     с кадрами с RCT (дубль внутри одной LAN), — DUPLICATE, как раньше.
//   - PRP_WRONG_LAN (W) — на кадр потока с RCT: LanId не A/B — всегда;
//     LanId A или B — если файл по имени — одна сеть (роль LAN A или
//     LAN B), а кадр пришёл по другой. Файл без такой роли с обеими LAN —
//     нормальный захват двух сетей [02, 3.2]: в нём, как и в файле
//     выхода LRE, событие даёт только LanId не A/B.
//   - PRP_LSDU_BAD (W) — на кадр потока с RCT, у которого LSDUsize ≠
//     len − 14 − 4·nVLAN [05, 6.1]; decode отмечает это и проблемой
//     формата PRPLSDUBad, но ошибкой формата это не становится: группа
//     «счётчик/формат» её не выдаёт.
//
// События выдаются по кадру (на dispatch потока, в том числе кадров из
// буфера прогрева), подряд идущие одного потока сливает приёмник в интервал
// со счётчиком. Кадры без валидных ASDU и кадры не SV потоку не
// принадлежат и событий не дают; объединённый поток A+B — тоже (кадры
// в нём — копии уже проверенных кадров LAN).

// dupCode возвращает код дубля smpCnt потока s: PRP_DUP_LEAK в файле выхода
// LRE для кадров без RCT, иначе DUPLICATE.
func dupCode(s *stream) Code {
	if s.fs.role == RoleLRE && s.src.LAN == LANNone {
		return CodePRPDupLeak
	}
	return CodeDuplicate
}

// prpLanID — LanId сети [05, 6.1].
func prpLanID(l LAN) int64 {
	switch l {
	case LANA:
		return 0xA
	case LANB:
		return 0xB
	default:
		return 0
	}
}

// prpP1Frame вызывается из prpStream.onFrame на каждый кадр не
// объединённого потока: PRP_LSDU_BAD и PRP_WRONG_LAN по кадру.
func (e *Engine) prpP1Frame(s *stream, tr *frameTransition) {
	fr := tr.Cur
	if !fr.HasRCT {
		return
	}
	if !fr.LSDUOK {
		ev := s.event(CodePRPLSDUBad, nil, fr)
		ev.Before, ev.After = int64(fr.LSDU), int64(fr.LSDUExp)
		e.emit(&ev)
	}
	want := s.fs.role.LAN()
	if fr.LAN == LANOther || want != LANNone && fr.LAN != want {
		ev := s.event(CodePRPWrongLAN, nil, fr)
		ev.Before, ev.After = int64(fr.LanID), prpLanID(want)
		e.emit(&ev)
	}
}
