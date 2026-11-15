package tutil

import (
	"math"
	"math/rand"
)

// RandBaseInt returns a pseudo-random integer in the half-open interval
// [base, base+limit) using math/rand. If limit is non-positive or the highest
// possible result would overflow int, it returns base.
// The result is not suitable for cryptographic use.
func RandBaseInt(base, limit int) int {
	if limit <= 0 || base > math.MaxInt-(limit-1) {
		return base
	}

	return base + rand.Intn(limit)
}

// RandInt returns a pseudo-random integer in the half-open interval [0, limit)
// using math/rand. If limit is less than or equal to zero, it returns zero. The
// result is not suitable for cryptographic use.
func RandInt(limit int) int {
	return RandBaseInt(0, limit)
}

// RandFloat32 returns a pseudo-random float32 in the half-open interval
// [0.0, 1.0) from the global math/rand source.
// The result is not suitable for cryptographic use.
func RandFloat32() float32 {
	return rand.Float32()
}
