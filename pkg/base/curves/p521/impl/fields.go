//go:generate go run github.com/bronlabs/bron-crypto/tools/field-codegen --mode unsaturated-solinas --modulus "2^521 - 1" --type Fp --sqrt sqrt --inv fpInv
//go:generate go run github.com/bronlabs/bron-crypto/tools/field-codegen --mode word-by-word-montgomery --modulus "2^521 - 657877501894328237357444332315020117536923257219387276263472201219398408051703" --type Fq --sqrt sqrt
package impl

import (
	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
)

func sqrt[FP fieldsImpl.FiniteFieldElementPtr[FP, F], F any](out, x, rootOfUnity *F, e uint64, progenitorExp []uint8) (ok ct.Bool) {
	return fieldsImpl.TonelliShanks[FP, F](out, x, rootOfUnity, e, progenitorExp)
}

// fpInv sets out to the inverse of a, if a is nonzero, as a^(p-2) with
// p - 2 = 2^521 - 3 = 4*(2^519 - 1) + 1. With x_k = a^(2^k - 1) the chain is
// x_519 = x_512^(2^7) * x_7 and a^(p-2) = x_519^4 * a: 524 squarings and 13
// multiplications.
func fpInv(out *Fp, a *Fp) (ok ct.Bool) {
	var x2, x3, x4, x7, x8, x16, x32, x64, x128, x256, x512, x519, inv Fp

	x2.Square(a)
	x2.Mul(&x2, a)
	x3.Square(&x2)
	x3.Mul(&x3, a)
	x4.Square(&x2)
	x4.Square(&x4)
	x4.Mul(&x4, &x2)
	x7.Set(&x4)
	for range 3 {
		x7.Square(&x7)
	}
	x7.Mul(&x7, &x3)
	x8.Set(&x4)
	for range 4 {
		x8.Square(&x8)
	}
	x8.Mul(&x8, &x4)
	x16.Set(&x8)
	for range 8 {
		x16.Square(&x16)
	}
	x16.Mul(&x16, &x8)
	x32.Set(&x16)
	for range 16 {
		x32.Square(&x32)
	}
	x32.Mul(&x32, &x16)
	x64.Set(&x32)
	for range 32 {
		x64.Square(&x64)
	}
	x64.Mul(&x64, &x32)
	x128.Set(&x64)
	for range 64 {
		x128.Square(&x128)
	}
	x128.Mul(&x128, &x64)
	x256.Set(&x128)
	for range 128 {
		x256.Square(&x256)
	}
	x256.Mul(&x256, &x128)
	x512.Set(&x256)
	for range 256 {
		x512.Square(&x512)
	}
	x512.Mul(&x512, &x256)
	x519.Set(&x512)
	for range 7 {
		x519.Square(&x519)
	}
	x519.Mul(&x519, &x7)
	inv.Square(&x519)
	inv.Square(&inv)
	inv.Mul(&inv, a)

	ok = a.IsNonZero()
	out.Select(ok, out, &inv)
	return ok
}
