package analysis

import (
	"slices"
	"testing"
)

func TestSmpCntZeros(t *testing.T) {
	var z SmpCntZeros
	for i := range int64(5) {
		z.Add(1000+i, 3)
	}
	if z.Count != 5 || z.First != 1000 || z.Last != 1004 ||
		!slices.Equal(z.Times, []int64{1000, 1001, 1002}) || !z.Truncated {
		t.Errorf("моменты %+v", z)
	}

	var one SmpCntZeros
	one.Add(7, SmpCntZerosMax)
	if one.Count != 1 || one.First != 7 || one.Last != 7 || one.Truncated || len(one.Times) != 1 {
		t.Errorf("один момент: %+v", one)
	}
}
