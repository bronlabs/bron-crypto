package aggrange

import (
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
)

// bitAt returns bit i, least significant first, of a big-endian integer encoding.
func bitAt(bigEndian []byte, i int) byte {
	index := len(bigEndian) - 1 - i/8
	if index < 0 {
		return 0
	}
	return (bigEndian[index] >> (i % 8)) & 1
}

// fitsInBits reports whether the canonical integer value of x lies in [0, 2^count).
func fitsInBits[S algebra.PrimeFieldElement[S]](x S, count int) bool {
	bigEndian := x.BytesBE()
	for i := count; i < 8*len(bigEndian); i++ {
		if bitAt(bigEndian, i) != 0 {
			return false
		}
	}
	return true
}

// digitBits returns the count least significant bits of x as field elements,
// least significant first, so that x = Σ_b bits[b]·2^b when x fits in count bits.
func digitBits[S algebra.PrimeFieldElement[S]](x S, count int, field algebra.PrimeField[S]) []S {
	bigEndian := x.BytesBE()
	bits := make([]S, count)
	for b := range count {
		bits[b] = field.FromUint64(uint64(bitAt(bigEndian, b)))
	}
	return bits
}
