//go:generate go run github.com/bronlabs/bron-crypto/tools/field-codegen --mode unsaturated-solinas --modulus "2^255 - 19" --type Fp --sqrt fpSqrt --inv fpInv
//go:generate go run github.com/bronlabs/bron-crypto/tools/field-codegen --mode word-by-word-montgomery --modulus "0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed" --type Fq --sqrt fqSqrt
package impl

import (
	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
)

func fpSqrt(out, x, rootOfUnity *Fp, e uint64, progenitorExp []uint8) (ok ct.Bool) {
	return fieldsImpl.TonelliShanks(out, x, rootOfUnity, e, progenitorExp)
}

func fqSqrt(out, x, rootOfUnity *Fq, e uint64, progenitorExp []uint8) (ok ct.Bool) {
	return fieldsImpl.TonelliShanks(out, x, rootOfUnity, e, progenitorExp)
}

// fpInv sets out to the inverse of a by the addition chain of
// a^(p-2) = a^(2^255 - 21), if a is nonzero.
func fpInv(out *Fp, a *Fp) (ok ct.Bool) {
	var _10, _11, _1100, _1111, _11110000, _11111111, x10, x20, x30, x60, x120, x240, x250, inv Fp

	// _10       = 2*1
	_10.Square(a)
	// _11       = 1 + _10
	_11.Mul(a, &_10)
	// _1100     = _11 << 2
	_1100.Square(&_11)
	_1100.Square(&_1100)
	// _1111     = _11 + _1100
	_1111.Mul(&_11, &_1100)
	// _11110000 = _1111 << 4
	_11110000.Square(&_1111)
	_11110000.Square(&_11110000)
	_11110000.Square(&_11110000)
	_11110000.Square(&_11110000)
	// _11111111 = _1111 + _11110000
	_11111111.Mul(&_1111, &_11110000)
	// x10       = _11111111 << 2 + _11
	x10.Square(&_11111111)
	x10.Square(&x10)
	x10.Mul(&x10, &_11)
	// x20       = x10 << 10 + x10
	x20.Set(&x10)
	for range 10 {
		x20.Square(&x20)
	}
	x20.Mul(&x20, &x10)
	// x30       = x20 << 10 + x10
	x30.Set(&x20)
	for range 10 {
		x30.Square(&x30)
	}
	x30.Mul(&x30, &x10)
	// x60       = x30 << 30 + x30
	x60.Set(&x30)
	for range 30 {
		x60.Square(&x60)
	}
	x60.Mul(&x60, &x30)
	// x120      = x60 << 60 + x60
	x120.Set(&x60)
	for range 60 {
		x120.Square(&x120)
	}
	x120.Mul(&x120, &x60)
	// x240      = x120 << 120 + x120
	x240.Set(&x120)
	for range 120 {
		x240.Square(&x240)
	}
	x240.Mul(&x240, &x120)
	// x250      = x240 << 10 + x10
	x250.Set(&x240)
	for range 10 {
		x250.Square(&x250)
	}
	x250.Mul(&x250, &x10)
	// return      (x250 << 2 + 1) << 3 + _11
	inv.Square(&x250)
	inv.Square(&inv)
	inv.Mul(&inv, a)
	inv.Square(&inv)
	inv.Square(&inv)
	inv.Square(&inv)
	inv.Mul(&inv, &_11)

	ok = a.IsNonZero()
	out.Select(ok, out, &inv)
	return ok
}
