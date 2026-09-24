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
		}
		s.counter.fill(&m.Counter)
		s.gap.fill(&m.Timing)
		s.timing.fill(&m.Timing)
		s.sync.fill(&m.Sync)
		s.prp.fill(&m.PRP)
		s.phase.fill(&m.Phase)
		s.capture.fill(&m.Capture)
		out = append(out, m)
	}
	return out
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
		out[i] = fi
	}
	return out
}
