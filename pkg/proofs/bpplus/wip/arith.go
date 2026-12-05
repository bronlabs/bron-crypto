package wip

import (
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
)

// powers returns (y, y^2, ..., y^n).
func powers[S algebra.PrimeFieldElement[S]](y S, n int) []S {
	out := make([]S, n)
	acc := y
	for i := range n {
		out[i] = acc
		acc = acc.Mul(y)
	}
	return out
}

// weightedInnerProduct returns a ⊙_y b = Σ a_i · y^{i+1} · b_i, where
// yPowers[i] = y^{i+1}. The caller guarantees matching lengths.
func weightedInnerProduct[S algebra.PrimeFieldElement[S]](a, b, yPowers []S) S {
	acc := a[0].Mul(yPowers[0]).Mul(b[0])
	for i := 1; i < len(a); i++ {
		acc = acc.Add(a[i].Mul(yPowers[i]).Mul(b[i]))
	}
	return acc
}

// scaled returns (c · v_0, ..., c · v_{n-1}).
func scaled[S algebra.PrimeFieldElement[S]](c S, v []S) []S {
	out := make([]S, len(v))
	for i, x := range v {
		out[i] = c.Mul(x)
	}
	return out
}
