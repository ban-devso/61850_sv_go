package analysis

// Группа «время», классификатор разрыва кадров prev→cur. Один разрыв — одно
// событие по приоритету [PLAN, уточнения п. 1]: PUBLISHER_PAUSE >
// WHOLE_SECOND_SKIP > STREAM_LOST > SMPCNT_GAP. События разрывов отдаются
// не в e.emit, а в e.gapEvent (cross.go): группа «межпотоковые» задерживает
// их и переклассифицирует в CAPTURE_LOSS. Файл принадлежит группе «время».

// gapStream — состояние классификатора на уровне потока.
type gapStream struct {
	// pause — последний переход стал паузой по времени (dt > k·Δt_frame,
	// кроме задержки кадра без потерь по счётчику, см. classifyGap);
	// event — стал событием разрыва (пауза или SMPCNT_GAP); timeOK — dt
	// перехода пригоден для временных детекторов. Читает timing.onTransition.
	pause, event, timeOK bool

	// Метрики пауз [02, 3.5], [05, 12.4]: число, суммарное время без потока
	// (dt − Δt_frame), паузы в целые секунды.
	pauses    uint64
	pauseTime int64
	wholeSec  uint64
}

// gapClass — результат классификации перехода.
type gapClass struct {
	code Code // 0 — не разрыв
	// pause — dt > k·Δt_frame; whole — |dt − N с| < WholeSecondTol, N ≥ 1.
	pause, whole bool
	// lostByCnt — потери по счётчику: CntStep − 1, для шага назад
	// (CntStep ≥ частота/2) — отрицательное CntStep − частота − 1.
	lostByCnt int64
	// lostByTime — потери по времени round(dt·частота/noASDU)·noASDU −
	// noASDU [02, 3.4 SMPCNT_GAP], [05, 12.1]; 0, если dt непригоден.
	lostByTime int64
	seconds    int32
}

// timeUsable сообщает, пригоден ли dt перехода для временных детекторов:
// dt > 0 и ни у одного из кадров метка не идёт назад в файле. Кадр
// с меткой назад даёт dt ≤ 0 на своём переходе и завышенный dt на
// следующем [02, 3.4 CAPTURE_TIME_BACK].
func timeUsable(tr *frameTransition) bool {
	return tr.Dt > 0 && !tr.Cur.Back && !tr.Prev.Back
}

// isTimeGap сообщает, что переход — пауза по времени: dt пригоден
// (timeUsable) и dt > k·Δt_frame, k = StreamLostK1 при noASDU = 1
// и StreamLostKN при noASDU ≥ 2 [02, 3.4 STREAM_LOST]. Сравнение
// dt·частота > k·noASDU·1 с — без округления Δt_frame до нс: dt ровно
// в k интервалов (1250 мкс при 4800/2 на мкс-метках) паузой не считается.
// Такой переход целиком принадлежит классификатору: группа «счётчик» на
// нём не выдаёт SMPCNT_BACK и DUPLICATE.
func isTimeGap(cfg *Config, rate int, tr *frameTransition) bool {
	if rate <= 0 || !timeUsable(tr) {
		return false
	}
	n := max(tr.NoASDU, 1)
	k := cfg.StreamLostK1
	if n > 1 {
		k = cfg.StreamLostKN
	}
	return float64(tr.Dt)*float64(rate) > k*float64(n)*1e9
}

// classifyGap классифицирует переход tr потока с частотой rate:
//
//  1. Потери по счётчику lostByCnt — отклонение шага smpCnt от 1 по модулю
//     частоты со знаком; по времени lostByTime — только при пригодном dt.
//  2. Пауза: dt > k·Δt_frame, k = StreamLostK1 при noASDU = 1 и StreamLostKN
//     при noASDU ≥ 2 [02, 3.4 STREAM_LOST]:
//     - PUBLISHER_PAUSE — есть разрыв SeqNr (HasSeq) и SeqGap ≤
//     PublisherPauseSeqMax: кадры не терялись в сети [02, 3.4];
//     - WHOLE_SECOND_SKIP — |dt − N с| < WholeSecondTol (N ≥ 1) и счётчик
//     «не видит» паузу: lostByTime − lostByCnt = N·частота с допуском
//     WholeSecondTol·частота + noASDU, то есть smpCnt формально непрерывен
//     и расходится со временем ровно на N секунд [05, 11.3];
//     - задержка кадра без потерь: smpCnt непрерывен (lostByCnt = 0)
//     и dt ≤ JitterDelayMaxFrames·Δt_frame — не разрыв, а джиттер [PLAN,
//     уточнения п. 7]: pause сбрасывается, переход идёт в TIME_JITTER
//     и в гистограмму интервалов (timing.go) как обычный интервал;
//     более длинная пауза при непрерывном smpCnt — STREAM_LOST;
//     - иначе STREAM_LOST.
//  3. Без паузы — SMPCNT_GAP при шаге счётчика вперёд 1 < CntStep <
//     частота/2; шаги назад и дубли — группа «счётчик».
func classifyGap(cfg *Config, rate int, tr *frameTransition) gapClass {
	var g gapClass
	if rate <= 0 || tr.FrameDt <= 0 {
		return g
	}
	step := tr.CntStep
	g.lostByCnt = int64(step) - 1
	if 2*step >= rate {
		g.lostByCnt = int64(step-rate) - 1
	}
	forward := step > 1 && 2*step < rate

	if timeUsable(tr) {
		n := int64(max(tr.NoASDU, 1))
		frames := (tr.Dt*int64(rate) + n*5e8) / (n * 1e9)
		g.lostByTime = frames*n - n
		g.pause = isTimeGap(cfg, rate, tr)
		g.seconds, g.whole = wholeSeconds(tr.Dt, cfg.WholeSecondTol.Nanoseconds())
		if !g.whole {
			g.seconds = 0
		}
	}
	switch {
	case g.pause && tr.HasSeq && tr.SeqGap <= int32(cfg.PublisherPauseSeqMax): //nolint:gosec // порог мал
		g.code = CodePublisherPause
	case g.pause && g.whole && cntBlind(cfg, rate, tr.NoASDU, &g):
		g.code = CodeWholeSecondSkip
	case g.pause && g.lostByCnt == 0 && frameDelay(cfg, rate, tr):
		g.pause, g.whole, g.seconds = false, false, 0
	case g.pause:
		g.code = CodeStreamLost
	case forward:
		g.code = CodeSmpCntGap
	default:
	}
	return g
}

// frameDelay сообщает, что dt перехода не больше JitterDelayMaxFrames·Δt_frame
// — предел задержки кадра без потерь [PLAN, уточнения п. 7]; сравнение, как
// в isTimeGap, без округления Δt_frame.
func frameDelay(cfg *Config, rate int, tr *frameTransition) bool {
	n := max(tr.NoASDU, 1)
	return float64(tr.Dt)*float64(rate) <= cfg.JitterDelayMaxFrames*float64(n)*1e9
}

// wholeSeconds возвращает ближайшее целое число секунд N ≥ 1 к dt и признак
// |dt − N с| < tol.
func wholeSeconds(dt, tol int64) (int32, bool) {
	const sec = int64(1e9)
	n := (dt + sec/2) / sec
	if n < 1 {
		return 0, false
	}
	d := dt - n*sec
	return int32(min(n, 1<<31-1)), d < tol && -d < tol //nolint:gosec // ограничено
}

// cntBlind сообщает, что счётчик не видит паузу в N = g.seconds секунд:
// потери по времени больше потерь по счётчику ровно на N·частота
// с допуском WholeSecondTol·частота + noASDU отсчётов.
func cntBlind(cfg *Config, rate, noASDU int, g *gapClass) bool {
	tol := cfg.WholeSecondTol.Nanoseconds()*int64(rate)/1e9 + int64(max(noASDU, 1))
	d := g.lostByTime - g.lostByCnt - int64(g.seconds)*int64(rate)
	return d <= tol && -d <= tol
}

// onTransition вызывается на каждый переход кадров потока с предыдущим
// кадром (tr.Prev ≠ nil) после группы «счётчик»: классифицирует разрыв,
// ведёт метрики пауз и отдаёт событие в e.gapEvent.
func (g *gapStream) onTransition(e *Engine, s *stream, tr *frameTransition) {
	c := classifyGap(&e.cfg, s.rate, tr)
	g.timeOK = s.rate > 0 && timeUsable(tr)
	g.pause, g.event = c.pause, c.code != 0
	if c.pause {
		g.pauses++
		g.pauseTime += tr.Dt - tr.FrameDt
		if c.whole {
			g.wholeSec++
		}
	}
	if c.code == 0 {
		return
	}
	ev := tr.event(s, c.code)
	ev.LostByCnt, ev.LostByTime, ev.Seconds = c.lostByCnt, c.lostByTime, c.seconds
	ev.Before, ev.After = int64(tr.PrevASDU.SmpCnt), int64(tr.ASDUs[0].SmpCnt)
	e.gapEvent(s, &ev)
}

// fill заполняет метрики пауз в StreamMetrics.Timing.
func (g *gapStream) fill(m *TimingMetrics) {
	m.Pauses, m.PauseTime, m.WholeSecondPauses = g.pauses, g.pauseTime, g.wholeSec
}
