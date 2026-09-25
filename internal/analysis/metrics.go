package analysis

// Сборка метрик в Finish [02, 3.5]. Ядро заполняет базовые поля, группы —
// свои вложенные структуры через fill. Файл принадлежит группе
// «агрегация/метрики/CLI».

// streamMetrics собирает метрики потоков в порядке создания; потоки без
// кадров (объединённый поток, в который ничего не отдали) пропускаются.
func (e *Engine) streamMetrics() []StreamMetrics {
	out := make([]StreamMetrics, 0, len(e.order))
	for _, s := range e.order {
		if s.frames == 0 {
			continue
		}
		m := StreamMetrics{
			Key:          s.key,
			Source:       s.src,
			Frames:       s.frames,
			ASDUs:        s.asdus,
			Rate:         s.rate,
			RateBy:       s.rateBy,
			NoASDU:       s.noASDU,
			RateEstimate: s.rateEst,
			RateMismatch: s.rateMismatch,
			RateFlags:    s.rateFlags,
			MaxSmpCnt:    s.maxCnt,
			FirstTS:      s.firstTS,
			LastTS:       s.lastTS,
			VLANPriority: int(s.prio),
			SmpCnt0:      s.zeros,
		}
		first, last := e.fileSpan(s)
		m.StartDelay = max(s.firstTS-first, 0)
		m.EndEarly = max(last-s.lastTS, 0)
		s.counter.fill(&m.Counter)
		s.gap.fill(&m.Timing)
		s.timing.fill(&m.Timing)
		s.sync.fill(&m.Sync)
		s.prp.fill(&m.PRP)
		s.phase.fill(&m.Phase)
		s.capture.fill(&m.Capture)
		s.dataset.fill(&m.Dataset)
		s.ident.fill(&m.Identity)
		out = append(out, m)
	}
	return out
}

// fileSpan возвращает метку первого и наибольшую метку кадров файла потока
// s [PLAN, уточнения п. 12]; для объединённого потока — наиболее раннее
// начало и поздний конец файлов его потоков LAN A и B.
func (e *Engine) fileSpan(s *stream) (first, last int64) {
	if !s.combined {
		return s.fs.firstTS, s.fs.maxTS
	}
	var n int
	for _, o := range e.order {
		if o.ks != s.ks || o.combined || o.frames == 0 || o.src.LAN != LANA && o.src.LAN != LANB {
			continue
		}
		if n == 0 || o.fs.firstTS < first {
			first = o.fs.firstTS
		}
		if n == 0 || o.fs.maxTS > last {
			last = o.fs.maxTS
		}
		n++
	}
	if n == 0 {
		return s.firstTS, s.lastTS
	}
	return first, last
}

// SmpCntZerosMax — лимит списка моментов smpCnt = 0 на поток: сутки
// захвата при одном моменте в секунду (≈ 0,7 МБ на поток).
const SmpCntZerosMax = 86400

// SmpCntZeros — моменты smpCnt = 0 потока [02, 3.5 P0]: «все» моменты,
// а не только последний. Момент бывает раз в секунду на поток, поэтому
// список полный до SmpCntZerosMax (сутки), дальше ведутся только Count
// и Last, выставляется Truncated.
type SmpCntZeros struct {
	Count     uint64  `json:"count"`
	First     int64   `json:"first_ts"` // нс Unix; 0 — моментов не было
	Last      int64   `json:"last_ts"`
	Times     []int64 `json:"times_ns"`  // нс Unix, по порядку потока
	Truncated bool    `json:"truncated"` // Times содержит не все моменты
}

// Add учитывает кадр с ASDU smpCnt = 0 (метка ts), храня не больше limit
// меток. Аллоцирует при росте списка — раз в секунду потока, не на кадр.
func (z *SmpCntZeros) Add(ts int64, limit int) {
	if z.Count == 0 {
		z.First = ts
	}
	z.Count++
	z.Last = ts
	if len(z.Times) < limit {
		z.Times = append(z.Times, ts)
	} else {
		z.Truncated = true
	}
}

// fileMetrics собирает сведения о файлах.
func (e *Engine) fileMetrics() []FileInfo {
	out := make([]FileInfo, len(e.files))
	for i, fs := range e.files {
		fi := fs.info
		fi.Frames, fi.SVFrames = fs.frames, fs.svFrames
		fi.FirstTS, fi.LastTS = fs.firstTS, fs.lastTS
		fi.Backwards = fs.backs
		fs.timing.fill(&fi.Timing)
		fs.cross.fill(&fi.Capture)
		fi.Role = fs.role
		out[i] = fi
	}
	return out
}
