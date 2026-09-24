//go:build linux

package main

import "syscall"

// peakRSS возвращает пик резидентной памяти процесса в байтах; на linux
// ru_maxrss — в килобайтах. 0 — неизвестно.
func peakRSS() uint64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil || ru.Maxrss < 0 {
		return 0
	}
	return uint64(ru.Maxrss) << 10
}
