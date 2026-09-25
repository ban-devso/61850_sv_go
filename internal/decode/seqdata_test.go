package decode

import (
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

func TestSeqDataValues(t *testing.T) {
	a := asduLE("Q", 1, 4)
	svtest.SetQuality(a.SeqData, 2, 0xFFFF_CA03) // биты 14–31 не используются
	var f Frame
	if err := f.Decode(encode(oneVLAN(a), nil)); err != nil {
		t.Fatal(err)
	}
	d := &f.ASDUs[0]
	if d.Channels() != 4 {
		t.Fatalf("каналов %d", d.Channels())
	}
	for i, want := range []int32{1000, -2000, 3000, -4000} {
		if v := d.Value(i); v != want {
			t.Errorf("канал %d: значение %d, ожидается %d", i, v, want)
		}
	}
	if q := d.Quality(0); q != 0 || !q.Good() {
		t.Errorf("канал 0: quality %#x", q)
	}
	q := d.Quality(2)
	if q != 0xFFFF_CA03 || q.Bits() != 0x0A03 {
		t.Errorf("канал 2: quality %#x, значимые биты %#x", q, q.Bits())
	}
	if q.Validity() != ValidityQuestionable || !q.Questionable() || q.Invalid() || !q.Test() || !q.Inaccurate() {
		t.Errorf("канал 2: признаки %s", q)
	}
	if q.Derived() {
		t.Error("канал 2: derived из бита 15, а не 13")
	}
}

func TestQualityFlags(t *testing.T) {
	tests := []struct {
		q    Quality
		want func(Quality) bool
		name string
	}{
		{0x0004, Quality.Overflow, "overflow"},
		{0x0008, Quality.OutOfRange, "outOfRange"},
		{0x0010, Quality.BadReference, "badReference"},
		{0x0020, Quality.Oscillatory, "oscillatory"},
		{0x0040, Quality.Failure, "failure"},
		{0x0080, Quality.OldData, "oldData"},
		{0x0100, Quality.Inconsistent, "inconsistent"},
		{0x0200, Quality.Inaccurate, "inaccurate"},
		{0x0400, Quality.Substituted, "substituted"},
		{0x0800, Quality.Test, "test"},
		{0x1000, Quality.OperatorBlocked, "operatorBlocked"},
		{0x2000, Quality.Derived, "derived"},
	}
	for _, tt := range tests {
		if !tt.want(tt.q) {
			t.Errorf("%s: бит %#x не распознан", tt.name, tt.q)
		}
		for _, o := range tests {
			if o.name != tt.name && o.want(tt.q) {
				t.Errorf("%#x: лишний признак %s", tt.q, o.name)
			}
		}
		if tt.q.Validity() != ValidityGood || !tt.q.Good() {
			t.Errorf("%s: validity %s", tt.name, tt.q.Validity())
		}
	}
}

func TestQualityValidity(t *testing.T) {
	tests := []struct {
		q                 Quality
		v                 Validity
		name              string
		good, inv, questi bool
	}{
		{0, ValidityGood, "good", true, false, false},
		// reserved трактуется как invalid [02, 3.1 п. 9], [05, 2.1].
		{1, ValidityReserved, "reserved", false, true, false},
		{2, ValidityInvalid, "invalid", false, true, false},
		{3, ValidityQuestionable, "questionable", false, false, true},
	}
	for _, tt := range tests {
		if tt.q.Validity() != tt.v || tt.q.Good() != tt.good || tt.q.Invalid() != tt.inv ||
			tt.q.Questionable() != tt.questi {
			t.Errorf("%#x: validity %s", tt.q, tt.q.Validity())
		}
		if s := tt.v.String(); s != tt.name {
			t.Errorf("validity %d: имя %q, ожидается %q", tt.v, s, tt.name)
		}
	}
}

func TestQualityString(t *testing.T) {
	tests := []struct {
		q    Quality
		want string
	}{
		{0, "good"},
		{0x0802, "invalid test"},
		{0x2000, "good derived"},
		{0x0441, "reserved failure substituted"},
		{0xFFFF_0000, "good"},
	}
	for _, tt := range tests {
		if s := tt.q.String(); s != tt.want {
			t.Errorf("%#x: %q, ожидается %q", uint32(tt.q), s, tt.want)
		}
	}
}

func TestScale92LE(t *testing.T) {
	a := asduLE("LE", 1, 8)
	var f Frame
	if err := f.Decode(encode(oneVLAN(a, asduLE("LE", 2, 4)), nil)); err != nil {
		t.Fatal(err)
	}
	d := &f.ASDUs[0]
	// Ток × 0,001 А: канал 0 — 1000 → 1 А; напряжение × 0,01 В: канал 4 —
	// 5000 → 50 В [05, 2].
	if v, ok := d.Scaled92LE(0); !ok || v != 1 {
		t.Errorf("IA %v %v", v, ok)
	}
	if v, ok := d.Scaled92LE(3); !ok || v != -4 {
		t.Errorf("IN %v %v", v, ok)
	}
	if v, ok := d.Scaled92LE(4); !ok || v != 50 {
		t.Errorf("UA %v %v", v, ok)
	}
	if _, ok := f.ASDUs[1].Scaled92LE(0); ok {
		t.Error("масштаб 9-2LE для 4 каналов")
	}
	if _, ok := d.Scaled92LE(8); ok {
		t.Error("масштаб канала 8 из 8")
	}
}

func TestSeqDataNoAlloc(t *testing.T) {
	var f Frame
	if err := f.Decode(encode(oneVLAN(asduLE("A", 1, 8)), nil)); err != nil {
		t.Fatal(err)
	}
	d := &f.ASDUs[0]
	var sum int64
	n := testing.AllocsPerRun(100, func() {
		for i := range d.Channels() {
			sum += int64(d.Value(i)) + int64(d.Quality(i).Bits())
		}
	})
	if n != 0 {
		t.Errorf("аллокаций %v", n)
	}
	_ = sum
}
