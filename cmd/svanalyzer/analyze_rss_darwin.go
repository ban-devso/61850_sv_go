//go:build darwin

package main

import "syscall"

// peakRSS возвращает пик резидентной памяти процесса в байтах; на darwin
// ru_maxrss — в байтах. 0 — неизвестно.
func peakRSS() uint64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil || ru.Maxrss < 0 {
		return 0
	}
	return uint64(ru.Maxrss)
}
