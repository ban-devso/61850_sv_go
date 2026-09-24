//go:build !darwin && !linux

package main

// peakRSS на других ОС неизвестен: 0.
func peakRSS() uint64 { return 0 }
