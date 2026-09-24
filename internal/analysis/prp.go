package analysis

// Группа «синхронизация и PRP», часть PRP [02, 3.2, 3.4]: PRP_SEQ_GAP по
// (Source, src MAC), объединённый поток A+B с дедупликацией по
// (smpCnt, SeqNr), PRP_LAN_MISSING. Файл принадлежит группе.

// prpEngine — состояние группы на уровне движка.
type prpEngine struct{} //nolint:unused // заготовка группы

// prpKey — состояние группы на уровне ключа потока (все источники).
type prpKey struct{} //nolint:unused // заготовка группы

// prpMAC — состояние группы на уровне (Source, src MAC).
type prpMAC struct{} //nolint:unused // заготовка группы

// prpStream — состояние группы на уровне потока.
type prpStream struct{}

// PRPMetrics — метрики группы в StreamMetrics.PRP.
type PRPMetrics struct{}

// prpOnMACFrame вызывается в порядке поступления на каждый кадр SV с RCT
// один раз (шаг 4 Feed), до увеличения счётчика ms.n: lost — число SeqNr,
// пропущенных после предыдущего кадра того же (Source, src MAC)
// (int16(Seq − lastSeq − 1)); при ms.has = false (первый кадр MAC) lost = 0.
// s — поток первой серии кадра или nil, если валидных ASDU нет.
func (e *Engine) prpOnMACFrame(_ *macState, _ *stream, _ *frameObs, _ int32) {}

// prpCombine вызывается в порядке поступления для каждой серии кадра
// из LAN A или B после её потока (шаг 6 Feed). ks.bothLANs() сообщает,
// встречался ли ключ в обеих LAN. Отобранные кадры группа отдаёт
// в e.feedStream(e.combinedStream(ks), fr, asdus); задержанные кадры
// должны быть скопированы (fr и asdus после возврата не действительны).
func (e *Engine) prpCombine(_ *keyState, _ *stream, _ *frameObs, _ []asduObs) {}

// onFrame вызывается на каждый кадр потока после sync.onFrame, в том числе
// у объединённого потока (s.combined).
func (p *prpStream) onFrame(_ *Engine, _ *stream, _ *frameTransition) {}

// prpFinish вызывается первым в Finish, до завершения прогрева потоков:
// здесь сбрасываются задержанные кадры объединённого потока.
func (e *Engine) prpFinish() {}

// fill заполняет метрики группы.
func (p *prpStream) fill(_ *PRPMetrics) {}
