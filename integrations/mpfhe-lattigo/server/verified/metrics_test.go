package verified

import (
	"math"
	"testing"

	"mpfhe"
)

// TestPrecisionWrapAndRounding checks precision near the modulus boundary and a nonintegral digit grid point.
func TestPrecisionWrapAndRounding(t *testing.T) {
	zero := precision(mpfhe.GoldPoly{0, GoldP - 1}, []int{0, 0}, 8)
	want := 8 / float64(GoldP)
	if zero.MaxAbs != want || math.Abs(zero.RMSE-want/math.Sqrt2) > 1e-30 {
		t.Fatalf("incorrect wrapped error: %+v", zero)
	}
	grid := precision(mpfhe.GoldPoly{GoldP / 8}, []int{1}, 8)
	if grid.MaxAbs != 1/float64(GoldP) || grid.RMSE != grid.MaxAbs {
		t.Fatalf("incorrect grid error: %+v", grid)
	}
}
