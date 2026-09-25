package oui

import "testing"

var sinkVendor string

func BenchmarkLookup(b *testing.B) {
	macs := [][6]byte{
		mustMAC(b, "9c:d3:32:00:a0:e3"), // /24
		mustMAC(b, "00:55:da:e0:00:01"), // /28
		mustMAC(b, "00:1b:c5:00:40:01"), // /36
		mustMAC(b, "9c:d3:31:00:00:00"), // нет в базе
	}
	base()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		sinkVendor, _ = Lookup(macs[i&3])
	}
}

// BenchmarkParse измеряет разбор встроенной базы — цену первого Lookup.
func BenchmarkParse(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		d, err := parse(raw)
		if err != nil {
			b.Fatal(err)
		}
		sinkVendor = d.src
	}
}
