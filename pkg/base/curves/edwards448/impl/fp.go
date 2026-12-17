package impl

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"slices"

	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
)

const (
	// FpE is the 2-adicity of p-1; p = 3 (mod 4).
	FpE = 1
	// FpBits is the field modulus bit length.
	FpBits = 448
	// FpBytes is the size of an Fp element in bytes.
	FpBytes = 56
	// FpWideBytes is the size of a wide Fp element in bytes.
	FpWideBytes = 2 * FpBytes
	// fpLimbs is the number of 64-bit limbs of a canonical element.
	fpLimbs = FpBytes / 8
)

var (
	// FpModulus is the field modulus p = 2^448 - 2^224 - 1 in little-endian bytes.
	FpModulus = [...]uint8{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}
	// FpRootOfUnity is the primitive 2^FpE-th root of unity, i.e. -1.
	FpRootOfUnity Fp
	// FpProgenitorExp is (p-3)/4, the exponent of the progenitor x^((p-3)/4).
	FpProgenitorExp = [...]uint8{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbf,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
	}

	// fpTwoTo448 is 2^448 mod p = 2^224 + 1, used to fold the high half of a wide input.
	fpTwoTo448 Fp
)

//nolint:gochecknoinits // parameters initialization
func init() {
	var one Fp
	one.SetOne()
	FpRootOfUnity.Neg(&one)
	fpTwoTo448.MustSetHex("0000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000001")
}

var _ fieldsImpl.PrimeFieldElement[*Fp] = (*Fp)(nil)

// Fp represents an element of GF(2^448 - 2^224 - 1).
type Fp struct {
	v fiatFpTightFieldElement
}

// Set sets the receiver to v.
func (f *Fp) Set(v *Fp) {
	f.v = v.v
}

// SetZero sets the receiver to zero.
func (f *Fp) SetZero() {
	f.v = fiatFpTightFieldElement{}
}

// SetOne sets the receiver to one.
func (f *Fp) SetOne() {
	f.v = fiatFpTightFieldElement{1}
}

// SetUint64 sets the receiver from v.
func (f *Fp) SetUint64(u uint64) {
	f.v = fiatFpTightFieldElement{u & ((1 << 56) - 1), u >> 56}
}

// Select conditionally assigns z or nz into the receiver.
func (f *Fp) Select(choice ct.Choice, z, nz *Fp) {
	fiatFpSelectznz((*[8]uint64)(&f.v), fiatFpUint1(choice), (*[8]uint64)(&z.v), (*[8]uint64)(&nz.v))
}

// Add sets the receiver to lhs + rhs.
func (f *Fp) Add(lhs, rhs *Fp) {
	fiatFpCarryAdd(&f.v, &lhs.v, &rhs.v)
}

// Double sets the receiver to 2*x.
func (f *Fp) Double(x *Fp) {
	fiatFpCarryAdd(&f.v, &x.v, &x.v)
}

// Sub sets the receiver to lhs - rhs.
func (f *Fp) Sub(lhs, rhs *Fp) {
	fiatFpCarrySub(&f.v, &lhs.v, &rhs.v)
}

// Neg sets the receiver to -v.
func (f *Fp) Neg(v *Fp) {
	fiatFpCarryOpp(&f.v, &v.v)
}

// Mul sets the receiver to lhs * rhs.
func (f *Fp) Mul(lhs, rhs *Fp) {
	fiatFpCarryMul(&f.v, (*fiatFpLooseFieldElement)(&lhs.v), (*fiatFpLooseFieldElement)(&rhs.v))
}

// Square sets the receiver to v^2.
func (f *Fp) Square(v *Fp) {
	fiatFpCarrySquare(&f.v, (*fiatFpLooseFieldElement)(&v.v))
}

// progenitor sets the receiver to a^((p-3)/4) = a^(2^446 - 2^222 - 1).
//
// Since p = 3 (mod 4) this single exponentiation yields both the inverse,
// a^(p-2) = a * (a^((p-3)/4))^4, and the square root candidate,
// a^((p+1)/4) = a * a^((p-3)/4). The addition chain is the one used by
// Ed448-Goldilocks: it builds a^(2^k - 1) for k = 2, 3, 6, 9, 18, 19, 37,
// 74, 111, 222, 223 and then assembles the exponent 1^223 || 0 || 1^222.
// It is fixed and independent of a, so it runs in constant time.
func (f *Fp) progenitor(a *Fp) {
	var t0, t1, t2 Fp

	t1.Square(a)
	t2.Mul(a, &t1) // a^(2^2 - 1)
	t1.Square(&t2)
	t2.Mul(a, &t1) // a^(2^3 - 1)
	fpSquareN(&t1, &t2, 3)
	t0.Mul(&t2, &t1) // a^(2^6 - 1)
	fpSquareN(&t1, &t0, 3)
	t0.Mul(&t2, &t1) // a^(2^9 - 1)
	fpSquareN(&t2, &t0, 9)
	t1.Mul(&t0, &t2) // a^(2^18 - 1)
	t0.Square(&t1)
	t2.Mul(a, &t0) // a^(2^19 - 1)
	fpSquareN(&t0, &t2, 18)
	t2.Mul(&t1, &t0) // a^(2^37 - 1)
	fpSquareN(&t0, &t2, 37)
	t1.Mul(&t2, &t0) // a^(2^74 - 1)
	fpSquareN(&t0, &t1, 37)
	t1.Mul(&t2, &t0) // a^(2^111 - 1)
	fpSquareN(&t0, &t1, 111)
	t2.Mul(&t1, &t0) // a^(2^222 - 1)
	t0.Square(&t2)
	t1.Mul(a, &t0) // a^(2^223 - 1)
	fpSquareN(&t0, &t1, 223)
	f.Mul(&t2, &t0) // a^(2^446 - 2^223 + 2^222 - 1) = a^(2^446 - 2^222 - 1)
}

func fpSquareN(out, in *Fp, n int) {
	out.Square(in)
	for range n - 1 {
		out.Square(out)
	}
}

// Inv sets the receiver to the inverse of a, if it exists.
func (f *Fp) Inv(a *Fp) (ok ct.Bool) {
	var out Fp
	out.progenitor(a)
	out.Square(&out)
	out.Square(&out)
	out.Mul(&out, a) // a^(4 * (p-3)/4 + 1) = a^(p-2)

	ok = a.IsNonZero()
	f.Select(ok, f, &out)
	return ok
}

// Div sets the receiver to lhs / rhs, if rhs is nonzero.
func (f *Fp) Div(lhs, rhs *Fp) (ok ct.Bool) {
	var rhsInv Fp
	ok = rhsInv.Inv(rhs)
	var out Fp
	out.Mul(lhs, &rhsInv)

	f.Select(ok, f, &out)
	return ok
}

// Sqrt sets the receiver to sqrt(v) if it exists.
func (f *Fp) Sqrt(v *Fp) (ok ct.Bool) {
	var out, check Fp
	out.progenitor(v)
	out.Mul(&out, v) // v^((p+1)/4)
	check.Square(&out)
	ok = check.Equal(v)
	f.Select(ok, f, &out)
	return ok
}

// Equal reports whether the receiver equals v.
func (f *Fp) Equal(rhs *Fp) ct.Bool {
	var diff Fp
	diff.Sub(f, rhs)
	return diff.IsZero()
}

// IsNonZero reports whether the receiver is nonzero.
func (f *Fp) IsNonZero() ct.Bool {
	var data [FpBytes]byte
	fiatFpToBytes(&data, &f.v)
	var v uint64
	for _, b := range data {
		v |= uint64(b)
	}
	return ct.Bool((v | -v) >> 63)
}

// IsZero reports whether the receiver is zero.
func (f *Fp) IsZero() ct.Bool {
	return f.IsNonZero() ^ 1
}

// IsOne reports whether the receiver is one.
func (f *Fp) IsOne() ct.Bool {
	var one Fp
	one.SetOne()
	return f.Equal(&one)
}

// SetUniformBytes sets the receiver from uniform bytes.
func (f *Fp) SetUniformBytes(componentsData ...[]byte) (ok ct.Bool) {
	if len(componentsData) != 1 {
		return 0
	}

	return f.SetBytesWide(componentsData[0])
}

// SetRandom sets the receiver from a random source.
func (f *Fp) SetRandom(prng io.Reader) (ok ct.Bool) {
	var data [FpWideBytes]byte
	_, err := io.ReadFull(prng, data[:])
	if err != nil {
		return 0
	}

	return f.SetBytesWide(data[:])
}

// ComponentsBytes returns component byte slices.
func (f *Fp) ComponentsBytes() [][]byte {
	return [][]byte{f.Bytes()}
}

// Degree returns the extension degree.
func (*Fp) Degree() uint64 {
	return 1
}

// SetLimbs sets the receiver from little-endian 64-bit limbs of a canonical value.
func (f *Fp) SetLimbs(data []uint64) (ok ct.Bool) {
	if len(data) != fpLimbs {
		return 0
	}

	var byteData [FpBytes]byte
	for i, limb := range data {
		binary.LittleEndian.PutUint64(byteData[8*i:], limb)
	}

	return f.SetBytes(byteData[:])
}

// SetBytes sets the receiver from canonical little-endian bytes, rejecting values >= p.
func (f *Fp) SetBytes(data []byte) (ok ct.Bool) {
	if len(data) != FpBytes {
		return 0
	}

	var dataBE, modulusBE [FpBytes]byte
	copy(dataBE[:], data)
	copy(modulusBE[:], FpModulus[:])
	slices.Reverse(dataBE[:])
	slices.Reverse(modulusBE[:])
	lt, _, _ := ct.CompareBytes(dataBE[:], modulusBE[:])

	var out Fp
	fiatFpFromBytes(&out.v, (*[FpBytes]uint8)(data))

	f.Select(lt, f, &out)
	return lt
}

// SetBytesWide reduces up to 112 little-endian bytes modulo p.
func (f *Fp) SetBytesWide(data []byte) (ok ct.Bool) {
	if len(data) > FpWideBytes {
		return 0
	}

	var wideData [FpWideBytes]byte
	copy(wideData[:], data)

	// Each half is below 2^448 and may exceed p; fiatFpFromBytes only splits
	// it into 56-bit limbs, which satisfy the tight bounds, and the carrying
	// operations below reduce it.
	var lo, hi Fp
	fiatFpFromBytes(&lo.v, (*[FpBytes]uint8)(wideData[:FpBytes]))
	fiatFpFromBytes(&hi.v, (*[FpBytes]uint8)(wideData[FpBytes:]))
	hi.Mul(&hi, &fpTwoTo448)
	f.Add(&lo, &hi)
	return 1
}

// Bytes returns the canonical little-endian byte encoding.
func (f *Fp) Bytes() []byte {
	var data [FpBytes]byte
	fiatFpToBytes(&data, &f.v)
	return data[:]
}

// Limbs returns the little-endian 64-bit limb representation of the canonical value.
func (f *Fp) Limbs() []uint64 {
	var limbs [fpLimbs]uint64
	data := f.Bytes()
	for i := range limbs {
		limbs[i] = binary.LittleEndian.Uint64(data[8*i:])
	}
	return limbs[:]
}

// MustSetHex sets the receiver from a big-endian hex string, panicking on failure.
func (f *Fp) MustSetHex(data string) {
	dataBytes, err := hex.DecodeString(data)
	if err != nil {
		panic(err)
	}
	slices.Reverse(dataBytes)

	ok := f.SetBytes(dataBytes)
	if ok != 1 {
		panic("cannot set bytes")
	}
}

// String returns the decimal representation of the receiver.
func (f *Fp) String() string {
	fBytes := f.Bytes()
	slices.Reverse(fBytes)
	fBi := new(big.Int).SetBytes(fBytes)
	return fBi.String()
}

// GoString returns the big-endian hex representation of the receiver.
func (f *Fp) GoString() string {
	fBytes := f.Bytes()
	slices.Reverse(fBytes)
	return "0x" + hex.EncodeToString(fBytes)
}
