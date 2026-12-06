package impl

import (
	"encoding/binary"
	"io"

	algebraimpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
)

const (
	// Size is the byte length of an encoded element.
	Size = 16
	// Limbs is the number of 64-bit limbs of an element.
	Limbs = 2
	// Bits is the number of bits of an element: the degree of the field over
	// GF(2).
	Bits = 128
)

var _ algebraimpl.FiniteFieldElementLowLevel[*Element] = (*Element)(nil)

// Element is an element of GF(2^128) = GF(2)[X] / (X^128 + X^7 + X^2 + X + 1)
// as two little-endian limbs: e[0] holds the coefficients of X^0..X^63 and
// e[1] those of X^64..X^127. Its byte encoding is little-endian too, byte i
// holding the coefficients of X^(8i)..X^(8i+7), the convention of the OT
// blocks it is used with.
//
// Every operation writes into its receiver, which may alias any operand, and
// runs in constant time: addition is XOR, multiplication uses the carry-less
// multiply instructions of amd64, arm64 and riscv64 when the CPU reports them
// and a branch-free shift-and-XOR loop otherwise, inversion is a fixed
// addition chain, and comparisons and selections go through masks. Only the
// lengths of byte slices are branched on.
type Element [Limbs]uint64

// Set sets e to v.
func (e *Element) Set(v *Element) {
	*e = *v
}

// SetZero sets e to 0.
func (e *Element) SetZero() {
	*e = Element{}
}

// SetOne sets e to 1.
func (e *Element) SetOne() {
	*e = Element{1, 0}
}

// SetBytes sets e from its Size-byte little-endian encoding and returns 1,
// or returns 0 and leaves e unchanged if data has any other length.
func (e *Element) SetBytes(data []byte) ct.Bool {
	if len(data) != Size {
		return ct.False
	}
	e[0] = binary.LittleEndian.Uint64(data[:8])
	e[1] = binary.LittleEndian.Uint64(data[8:])
	return ct.True
}

// Bytes returns the Size-byte little-endian encoding of e.
func (e *Element) Bytes() []byte {
	out := make([]byte, Size)
	binary.LittleEndian.PutUint64(out[:8], e[0])
	binary.LittleEndian.PutUint64(out[8:], e[1])
	return out
}

// ComponentsBytes returns the Bits coefficients of e over GF(2), one byte
// each holding 0 or 1, the coefficient of X^i at index i.
func (e *Element) ComponentsBytes() [][]byte {
	out := make([][]byte, Bits)
	for i := range Bits {
		out[i] = []byte{byte(e[i/64] >> (i % 64) & 1)}
	}
	return out
}

// SetUniformBytes sets e from Bits components of at least one byte each,
// the lowest bit of the first byte of component i being the coefficient of
// X^i, so uniform bytes give a uniform element; it returns 0 and leaves e
// unchanged on any other shape. It inverts ComponentsBytes.
func (e *Element) SetUniformBytes(componentsData ...[]byte) ct.Bool {
	if len(componentsData) != Bits {
		return ct.False
	}
	var out Element
	for i, component := range componentsData {
		if len(component) == 0 {
			return ct.False
		}
		out[i/64] |= uint64(component[0]&1) << (i % 64)
	}
	*e = out
	return ct.True
}

// SetRandom sets e to a uniform element drawn from prng, or returns 0 and
// leaves e unchanged if the read fails.
func (e *Element) SetRandom(prng io.Reader) ct.Bool {
	var data [Size]byte
	if _, err := io.ReadFull(prng, data[:]); err != nil {
		return ct.False
	}
	return e.SetBytes(data[:])
}

// Degree returns the degree of the field over GF(2), Bits.
func (*Element) Degree() uint64 {
	return Bits
}

// Select sets e to z if choice is 0 and to nz if choice is 1, through a
// mask. Only the lowest bit of choice is used.
func (e *Element) Select(choice ct.Choice, z, nz *Element) {
	mask := -uint64(choice & ct.One)
	e[0] = z[0] ^ ((z[0] ^ nz[0]) & mask)
	e[1] = z[1] ^ ((z[1] ^ nz[1]) & mask)
}

// Equal returns 1 if e and v are the same element and 0 otherwise.
func (e *Element) Equal(v *Element) ct.Bool {
	return ct.IsZero((e[0] ^ v[0]) | (e[1] ^ v[1]))
}

// IsZero returns 1 if e is 0.
func (e *Element) IsZero() ct.Bool {
	return ct.IsZero(e[0] | e[1])
}

// IsNonZero returns 1 if e is not 0.
func (e *Element) IsNonZero() ct.Bool {
	return e.IsZero() ^ ct.One
}

// IsOne returns 1 if e is 1.
func (e *Element) IsOne() ct.Bool {
	return ct.IsZero((e[0] ^ 1) | e[1])
}

// Add sets e to lhs + rhs, the XOR of the limbs.
func (e *Element) Add(lhs, rhs *Element) {
	e[0] = lhs[0] ^ rhs[0]
	e[1] = lhs[1] ^ rhs[1]
}

// Double sets e to 2·v, which is 0 in characteristic 2.
func (e *Element) Double(*Element) {
	e.SetZero()
}

// Sub sets e to lhs − rhs, which is lhs + rhs in characteristic 2.
func (e *Element) Sub(lhs, rhs *Element) {
	e.Add(lhs, rhs)
}

// Neg sets e to −v, which is v in characteristic 2.
func (e *Element) Neg(v *Element) {
	e.Set(v)
}

// Mul sets e to lhs · rhs.
func (e *Element) Mul(lhs, rhs *Element) {
	mul(e, lhs, rhs)
}

// Square sets e to v².
func (e *Element) Square(v *Element) {
	sqrN(e, v, 1)
}

// Inv sets e to v⁻¹ and returns 1, or sets e to 0 and returns 0 if v is 0.
// The inverse is v^(2^128 − 2) by the Itoh–Tsujii addition chain, so the
// time does not depend on v.
func (e *Element) Inv(v *Element) ct.Bool {
	ok := v.IsNonZero()
	inv(e, v)
	return ok
}

// Div sets e to lhs / rhs and returns 1, or sets e to 0 and returns 0 if
// rhs is 0.
func (e *Element) Div(lhs, rhs *Element) ct.Bool {
	var rhsInv Element
	ok := rhsInv.Inv(rhs)
	e.Mul(lhs, &rhsInv)
	return ok
}

// Sqrt sets e to the square root of v, which every element of a binary
// field has, v^(2^127), and returns 1.
func (e *Element) Sqrt(v *Element) ct.Bool {
	sqrN(e, v, Bits-1)
	return ct.True
}

// DotProduct sets out to Σ a[i]·b[i]. The carry-less products are
// accumulated before reduction, which is sound because reduction modulo
// the field polynomial is linear and a sum of products of degree at most
// 254 stays below 2^255, so the sum costs one reduction and the multiplies
// of different terms pipeline. It panics if the slices differ in length.
// out may be an element of a or b.
func DotProduct(out *Element, a, b []Element) {
	if len(a) != len(b) {
		panic("bf128: slices have different lengths")
	}
	dot(out, a, b)
}

// clmulAcc XORs the 256-bit carry-less product of el and rhs into z with the
// shift-and-XOR method from Section 2.3 of "Guide to Elliptic Curve
// Cryptography" (Hankerson, Menezes, Vanstone). It is branch-free on the
// operand bits.
func clmulAcc(z *[2 * Limbs]uint64, el, rhs *Element) {
	b := [Limbs + 1]uint64{rhs[0], rhs[1], 0}
	for k := range 64 {
		for j := range Limbs {
			// conditionally add a copy of shifted B to C, depending on the appropriate bit of A
			mask := -(el[j] >> k & 0x01) // if A[j] >> k & 0x01 == 1 then 0xFFF... else 0x000...
			for i := range Limbs + 1 {
				z[j+i] ^= b[i] & mask
			}
		}
		for i := Limbs; i > 0; i-- {
			b[i] = b[i]<<1 | b[i-1]>>63
		}
		b[0] <<= 1
	}
}

// mulGeneric sets out to el * rhs with clmulAcc and reduceGeneric. out may
// alias el or rhs.
func mulGeneric(out, el, rhs *Element) {
	var z [2 * Limbs]uint64
	clmulAcc(&z, el, rhs)
	reduceGeneric(out, &z)
}

// dotGeneric sets out to Σ a[i]·b[i] with one reduction; see DotProduct.
func dotGeneric(out *Element, a, b []Element) {
	var z [2 * Limbs]uint64
	for i := range a {
		clmulAcc(&z, &a[i], &b[i])
	}
	reduceGeneric(out, &z)
}

// reduceGeneric sets out to the 256-bit polynomial z reduced modulo
// X^128 + X^7 + X^2 + X + 1 (stacked precomputation of Algorithm 2.40 in t,
// see Figure 2.9). It is branch-free.
func reduceGeneric(out *Element, z *[2 * Limbs]uint64) {
	for i := 2*Limbs - 1; i >= Limbs; i-- {
		z[i-2] ^= z[i] << 7
		z[i-1] ^= z[i] >> 57
		z[i-2] ^= z[i] << 2
		z[i-1] ^= z[i] >> 62
		z[i-2] ^= z[i] << 1
		z[i-1] ^= z[i] >> 63
		z[i-2] ^= z[i]
	}
	out[0], out[1] = z[0], z[1]
}

// spread maps bit j of the low 32 bits of x to bit 2j, which is the
// squaring map on polynomials over GF(2): (Σ a_j X^j)^2 = Σ a_j X^(2j).
func spread(x uint64) uint64 {
	x &= 0xFFFFFFFF
	x = (x | x<<16) & 0x0000FFFF0000FFFF
	x = (x | x<<8) & 0x00FF00FF00FF00FF
	x = (x | x<<4) & 0x0F0F0F0F0F0F0F0F
	x = (x | x<<2) & 0x3333333333333333
	x = (x | x<<1) & 0x5555555555555555
	return x
}

// sqrNGeneric sets out to el^(2^n), that is el squared n times, by bit
// spreading and reduction. It is branch-free on the operand bits. out may
// alias el.
func sqrNGeneric(out, el *Element, n int) {
	x := *el
	for range n {
		z := [2 * Limbs]uint64{spread(x[0]), spread(x[0] >> 32), spread(x[1]), spread(x[1] >> 32)}
		reduceGeneric(&x, &z)
	}
	*out = x
}

// inv sets out to el^(2^128 - 2) = (el^(2^127 - 1))^2, the inverse of a
// non-zero el, with the Itoh–Tsujii addition chain 1, 2, 3, 6, 7, 14, 28,
// 56, 63, 126, 127 for the exponent 2^k - 1: 127 squarings and 10
// multiplications through sqrN and mul, hence constant time on both paths.
// inv(0) = 0.
func inv(out, el *Element) {
	var t, e3, e7, e14, e28, e63 Element
	sqrN(&t, el, 1)
	mul(&t, &t, el) // el^(2^2 - 1)
	sqrN(&t, &t, 1)
	mul(&e3, &t, el) // el^(2^3 - 1)
	sqrN(&t, &e3, 3)
	mul(&t, &t, &e3) // el^(2^6 - 1)
	sqrN(&t, &t, 1)
	mul(&e7, &t, el) // el^(2^7 - 1)
	sqrN(&t, &e7, 7)
	mul(&e14, &t, &e7) // el^(2^14 - 1)
	sqrN(&t, &e14, 14)
	mul(&e28, &t, &e14) // el^(2^28 - 1)
	sqrN(&t, &e28, 28)
	mul(&t, &t, &e28) // el^(2^56 - 1)
	sqrN(&t, &t, 7)
	mul(&e63, &t, &e7) // el^(2^63 - 1)
	sqrN(&t, &e63, 63)
	mul(&t, &t, &e63) // el^(2^126 - 1)
	sqrN(&t, &t, 1)
	mul(&t, &t, el) // el^(2^127 - 1)
	sqrN(out, &t, 1)
}
