package algebrautils

import (
	"io"
	"math/bits"
	"slices"

	"golang.org/x/exp/constraints"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/iterutils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
)

// RandomNonIdentity samples a random element from the given finite monoid that is not the identity element.
func RandomNonIdentity[M interface {
	algebra.FiniteStructure[E]
	algebra.Monoid[E]
}, E algebra.MonoidElement[E]](m M, prng io.Reader) (E, error) {
	out, err := Random(m, prng, func(e E) bool {
		return !e.IsOpIdentity()
	})
	if err != nil {
		return *new(E), errs.Wrap(err)
	}
	return out, nil
}

// RandomTorsionFreeNonIdentity samples a random element from the given finite module that is not the identity element and is torsion-free.
func RandomTorsionFreeNonIdentity[M interface {
	algebra.Module[E, S]
	algebra.FiniteStructure[E]
}, E algebra.ModuleElement[E, S], S algebra.UintLike[S]](m M, prng io.Reader) (E, error) {
	out, err := Random(m, prng, func(e E) bool {
		return !e.IsOpIdentity() || e.IsTorsionFree()
	})
	if err != nil {
		return *new(E), errs.Wrap(err)
	}
	return out, nil
}

// Random samples a random element from the given finite structure that satisfies all provided predicates.
func Random[S algebra.FiniteStructure[E], E algebra.Element[E]](s S, prng io.Reader, predicates ...func(E) bool) (E, error) {
	validationErrors := []error{}
	if utils.IsNil(s) {
		validationErrors = append(validationErrors, ErrIsNil.WithMessage("structure"))
	}
	if prng == nil {
		validationErrors = append(validationErrors, ErrIsNil.WithMessage("prng"))
	}
	for _, p := range predicates {
		if p == nil {
			validationErrors = append(validationErrors, ErrIsNil.WithMessage("predicate"))
		}
	}
	if len(validationErrors) > 0 {
		return *new(E), errs.Join(validationErrors...)
	}
	for {
		out, err := s.Random(prng)
		if err != nil {
			return *new(E), errs.Wrap(err)
		}
		if len(predicates) == 0 || sliceutils.All(predicates, func(p func(E) bool) bool {
			return p(out)
		}) {

			return out, nil
		}
	}
}

// AsUnsignedNumeric converts an unsigned integer to an UnsignedNumeric.
func AsUnsignedNumeric[T constraints.Unsigned](n T) algebra.UnsignedNumeric {
	return num.N().FromUint64(uint64(n))
}

// AsSignedNumeric converts a signed integer to a SignedNumeric.
func AsSignedNumeric[T constraints.Signed](n T) algebra.SignedNumeric {
	return num.Z().FromInt64(int64(n))
}

// Fold applies the binary operation of the given operand type to all provided elements, returning the final result.
func Fold[S algebra.Operand[S]](first S, rest ...S) S {
	if len(rest) == 0 {
		return first
	}
	return iterutils.Reduce(slices.Values(rest), first, func(acc S, e S) S {
		return acc.Op(e)
	})
}

// Sum applies the addition operation of the given summand type to all provided elements, returning the final result.
func Sum[S algebra.Summand[S]](first S, rest ...S) S {
	if len(rest) == 0 {
		return first
	}
	return iterutils.Reduce(slices.Values(rest), first, func(acc S, e S) S {
		return acc.Add(e)
	})
}

// Prod applies the multiplication operation of the given multiplicand type to all provided elements, returning the final result.
func Prod[M algebra.Multiplicand[M]](first M, rest ...M) M {
	if len(rest) == 0 {
		return first
	}
	return iterutils.Reduce(slices.Values(rest), first, func(acc M, e M) M {
		return acc.Mul(e)
	})
}

// ScalarMul computes the scalar multiplication of the given base element by the given exponent using a fixed-window method.
func ScalarMul[E algebra.MonoidElement[E], S algebra.UnsignedNumeric](base E, exponent S) E {
	return scalarMul(base, exponent.BytesBE())
}

// ScalarMulSigned computes the scalar multiplication of the given base element by the given signed exponent using a fixed-window method.
func ScalarMulSigned[E algebra.GroupElement[E], S algebra.SignedNumeric](base E, exponent S) E {
	isNegative := ct.Choice(exponent.TwosComplementBytesBE()[0] >> 7)
	baseBytes := base.Bytes()
	baseInvBytes := base.OpInv().Bytes()
	outBytes := ct.CSelectInts(isNegative, baseBytes, baseInvBytes)
	group := algebra.StructureMustBeAs[algebra.Group[E]](base.Structure())
	out, err := group.FromBytes(outBytes)
	if err != nil {
		panic("algebrautils: failed to parse base or its inverse from bytes")
	}
	return scalarMul(out, exponent.AbsBytesBE())
}

func scalarMul[E algebra.MonoidElement[E]](base E, exponentBytesBE []byte) E {
	monoid := algebra.StructureMustBeAs[algebra.Monoid[E]](base.Structure())

	precomputed := make([]E, 16)
	precomputed[0] = monoid.OpIdentity()
	precomputed[1] = base
	for i := 2; i < 16; i += 2 {
		precomputed[i] = precomputed[i/2].Op(precomputed[i/2])
		precomputed[i+1] = precomputed[i].Op(base)
	}

	res := monoid.OpIdentity()
	exponentBigEndianBytes := exponentBytesBE
	for _, si := range exponentBigEndianBytes {
		res = res.Op(res)
		res = res.Op(res)
		res = res.Op(res)
		res = res.Op(res)
		w := (si >> 4) & 0b1111
		res = res.Op(precomputed[w])

		res = res.Op(res)
		res = res.Op(res)
		res = res.Op(res)
		res = res.Op(res)
		w = si & 0b1111
		res = res.Op(precomputed[w])
	}

	return res
}

// ScalarMulNative computes the scalar multiplication of the given base element by the given exponent.
func ScalarMulNative[E algebra.MonoidElement[E], S constraints.Unsigned](base E, exponent S) E {
	return scalarMulNative(base, exponent)
}

// ScalarMulSignedNative computes the scalar multiplication of the given base element by the given signed exponent.
func ScalarMulSignedNative[E algebra.GroupElement[E], S constraints.Signed](base E, exponent S) E {
	isNegative := ct.IsNegative(exponent)

	baseBytes := base.Bytes()
	baseInvBytes := base.OpInv().Bytes()
	outBytes := ct.CSelectInts(isNegative, baseBytes, baseInvBytes)
	group := algebra.StructureMustBeAs[algebra.Group[E]](base.Structure())
	outBase, err := group.FromBytes(outBytes)
	if err != nil {
		panic("algebrautils: failed to parse base or its inverse from bytes")
	}

	outExponent := ct.CSelectInt(isNegative, exponent, -exponent)
	return scalarMulNative(outBase, uint64(outExponent))
}

func scalarMulNative[E algebra.MonoidElement[E], S constraints.Unsigned](e E, s S) E {
	monoid := algebra.StructureMustBeAs[algebra.Monoid[E]](e.Structure())

	if s == 0 {
		return monoid.OpIdentity()
	}
	x := e.Clone()
	y := monoid.OpIdentity()
	for s > 1 {
		if (s & 1) != 0 {
			y = y.Op(x)
		}
		x = x.Op(x)
		s >>= 1
	}
	return x.Op(y)
}

// MultiScalarMul performs a Pippenger-style multi-scalar multiplication:
//
//	sum_i scalars[i] * points[i]
//
// using a fixed window size w.
//
// It assumes S.Bytes() is big-endian. Bits are extracted in LSB-first order.
//
// It is not constant time. The bucket accumulation skips zero windows and
// indexes the buckets by the windows of each scalar, and the naive path for
// small n is a windowed scalar multiplication with a table lookup indexed by
// the scalar nibbles, so the running time and memory access pattern depend on
// the scalars. Callers that multiply secret scalars, such as provers
// committing to their witnesses, leak information about them to a local
// observer that can time the call.
func MultiScalarMul[E algebra.MonoidElement[E], S algebra.UnsignedNumeric](
	scalars []S,
	points []E,
) E {
	n := len(points)
	if n == 0 {
		panic("MultiScalarMul: no points")
	}
	if n != len(scalars) {
		panic("MultiScalarMul: number of points and scalars must be equal")
	}

	monoid := algebra.StructureMustBeAs[algebra.Monoid[E]](points[0].Structure())

	// Use naive method for small n.
	if n <= 7 {
		acc := monoid.OpIdentity()
		for i := range n {
			acc = acc.Op(ScalarMul(points[i], scalars[i]))
		}
		return acc
	}

	// Precompute scalar bytes and max bit length.
	scalarBytes := make([][]byte, n)
	maxBits := 0
	for i, s := range scalars {
		b := s.BytesBE()
		scalarBytes[i] = b
		if numBits := len(b) * 8; numBits > maxBits {
			maxBits = numBits
		}
	}
	if maxBits == 0 {
		// All scalars are zero.
		return monoid.OpIdentity()
	}

	// Choose window size w.
	// A heuristic: w ≈ log2(n), but clamp to [2, 16].
	w := 0
	if n > 0 {
		w = bits.Len(uint(n)) // log2(n) rounded up
	}
	if w < 2 {
		w = 2
	}
	if w > 16 {
		w = 16
	}

	windowSize := 1 << w
	numWindows := (maxBits + w - 1) / w // ceil(maxBits / w)

	// Helper: get window of w bits starting at bit position `start` (LSB = bit 0).
	getWindow := func(b []byte, start int) uint {
		if len(b) == 0 {
			return 0
		}
		var acc uint
		for k := range w {
			bitIndex := start + k
			byteCount := len(b)
			byteIndexFromLSB := bitIndex / 8
			if byteIndexFromLSB >= byteCount {
				break
			}
			byteIndex := byteCount - 1 - byteIndexFromLSB
			shift := uint(bitIndex % 8)
			bit := (b[byteIndex] >> shift) & 1
			acc |= uint(bit) << uint(k)
		}
		return acc
	}

	acc := monoid.OpIdentity()
	for wIdx := numWindows - 1; wIdx >= 0; wIdx-- {
		for range w {
			acc = acc.Op(acc)
		}
		buckets := make([]E, windowSize)
		for i := range buckets {
			buckets[i] = monoid.OpIdentity()
		}
		startBit := wIdx * w
		for i := range n {
			win := getWindow(scalarBytes[i], startBit)
			if win == 0 {
				continue
			}
			buckets[win] = buckets[win].Op(points[i])
		}

		// Summation by running sum from highest bucket down.
		// This gives: sum_{k=1}^{windowSize-1} k * bucket_k
		// with only ~windowSize additions.
		running := monoid.OpIdentity()
		for k := windowSize - 1; k > 0; k-- {
			if isIdentity := buckets[k].IsOpIdentity(); !isIdentity {
				running = running.Op(buckets[k])
			}
			acc = acc.Op(running)
		}
	}

	return acc
}
