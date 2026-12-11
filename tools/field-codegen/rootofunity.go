package main

import (
	"math/big"
	"strings"
)

// ParseModulus evaluates a modulus expression of the form used by the
// generate directives of the impl packages: a sum of terms separated by + and
// -, each term a power 2^k or an integer literal in decimal or 0x hex.
func ParseModulus(expr string) *big.Int {
	modulus := new(big.Int)
	sign := 1
	term := ""
	flush := func() {
		term = strings.TrimSpace(term)
		if term == "" {
			return
		}
		var value *big.Int
		if base, exp, isPower := strings.Cut(term, "^"); isPower {
			b := MustOk(new(big.Int).SetString(strings.TrimSpace(base), 0))
			e := MustOk(new(big.Int).SetString(strings.TrimSpace(exp), 0))
			value = new(big.Int).Exp(b, e, nil)
		} else {
			value = MustOk(new(big.Int).SetString(term, 0))
		}
		if sign < 0 {
			value.Neg(value)
		}
		modulus.Add(modulus, value)
		term = ""
	}
	for _, c := range expr {
		switch c {
		case '+':
			flush()
			sign = 1
		case '-':
			flush()
			sign = -1
		default:
			term += string(c)
		}
	}
	flush()
	return modulus
}

// ComputeRootOfUnity returns the modulus p of the expression and the primitive
// 2^e-th root of unity z = d^((p-1)/2^e) mod p, where 2^e is the largest power
// of two dividing p-1 and d is the smallest quadratic non-residue. Tonelli-Shanks
// works with any primitive 2^e-th root of unity; the choice only fixes which of
// the two square roots it returns.
func ComputeRootOfUnity(modulusStr string) (rootOfUnity, modulus *big.Int) {
	modulus = ParseModulus(modulusStr)
	if !modulus.ProbablyPrime(64) {
		panic("modulus is not prime: " + modulusStr)
	}

	pMinusOne := new(big.Int).Sub(modulus, big.NewInt(1))
	legendreExp := new(big.Int).Rsh(pMinusOne, 1)
	d := big.NewInt(2)
	for new(big.Int).Exp(d, legendreExp, modulus).Cmp(pMinusOne) != 0 {
		d.Add(d, big.NewInt(1))
	}

	e := pMinusOne.TrailingZeroBits()
	rootOfUnity = new(big.Int).Exp(d, new(big.Int).Rsh(pMinusOne, e), modulus)
	return rootOfUnity, modulus
}
