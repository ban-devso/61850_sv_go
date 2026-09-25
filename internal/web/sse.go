package web

import (
	"io"
	"net/http"
	"time"
)

// Интервалы SSE: прогресс не чаще 10 раз в секунду [06]; комментарий
// keep-alive — чтобы прокси и браузер не закрывали тихое соединение.
const (
	sseProgressEvery = 100 * time.Millisecond
	ssePingEvery     = 15 * time.Second
)

// handleEvents — SSE анализа: progress, затем done или error [06].
// Подключение к завершённому анализу сразу даёт done или error.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	e := s.entryOf(w, r)
	if e == nil {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "потоковая передача не поддерживается")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	tick := time.NewTicker(sseProgressEvery)
	defer tick.Stop()
	lastPing := time.Now()
	var last progressJSON
	sent := false
	for {
		select {
		case <-e.done:
			s.sseFinal(w, e)
			fl.Flush()
			return
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
		p := e.progress()
		// Прогресс шлётся при изменении (elapsed_ns меняется всегда, его
		// не сравниваем) и первым событием.
		cmp := p
		cmp.ElapsedNs = last.ElapsedNs
		if !sent || cmp != last {
			if sseEvent(w, "progress", p) != nil {
				return
			}
			fl.Flush()
			last, sent = p, true
			lastPing = time.Now()
		} else if time.Since(lastPing) >= ssePingEvery {
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
			lastPing = time.Now()
		}
	}
}

// sseFinal пишет итоговое событие: done со сводкой или error.
func (s *Server) sseFinal(w io.Writer, e *entry) {
	state, msg, _ := e.snapshot()
	var err error
	if state == stateDone {
		err = sseEvent(w, "done", s.summary(e))
	} else {
		err = sseEvent(w, "error", errorJSON{Error: msg})
	}
	if err != nil {
		s.log.Debug("SSE: клиент отключился", "id", e.id, "err", err)
	}
}
