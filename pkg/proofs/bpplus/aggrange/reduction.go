package aggrange

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
)

// reduction holds the challenge-dependent quantities of Appendix F step 3
// that both parties compute from (y, z): the powers of y, the aggregation
// vector d = Σ_j z^{2j} d_j, and the constant δ.
type reduction[S algebra.PrimeFieldElement[S]] struct {
	y S
	z S
	// yPowers[i] = y^{i+1} for i < n and yNext = y^{n+1}.
	yPowers []S
	yNext   S
	// zSquares[j] = z^{2(j+1)} for j < m.
	zSquares []S
	// d[i] = z^{2(j+1)} · 2^b for i = j·τ + b.
	d     []S
	delta S
}

func newReduction[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], field algebra.PrimeField[S], challenge *Challenge[S]) *reduction[S] {
	n := params.Length()
	tau := params.digitBits
	m := params.count
	y, z := challenge.y, challenge.z

	yPowers := make([]S, n)
	acc := y
	for i := range n {
		yPowers[i] = acc
		acc = acc.Mul(y)
	}
	yNext := acc

	z2 := z.Mul(z)
	zSquares := make([]S, m)
	acc = z2
	for j := range m {
		zSquares[j] = acc
		acc = acc.Mul(z2)
	}

	twoPowers := make([]S, tau)
	two := field.FromUint64(2)
	acc = field.One()
	for b := range tau {
		twoPowers[b] = acc
		acc = acc.Mul(two)
	}
	// acc is now 2^τ, so digitMax = 2^τ − 1 = ⟨1^τ, (2^0, …, 2^{τ−1})⟩.
	digitMax := acc.Sub(field.One())

	d := make([]S, n)
	for i := range n {
		d[i] = zSquares[i/tau].Mul(twoPowers[i%tau])
	}

	sumY := field.Zero()
	for _, yi := range yPowers {
		sumY = sumY.Add(yi)
	}
	sumZSquares := field.Zero()
	for _, zj := range zSquares {
		sumZSquares = sumZSquares.Add(zj)
	}
	// δ = z·⟨1, y^n⟩ − z·y^{n+1}·⟨1, d⟩ − z²·⟨1, y^n⟩ with ⟨1, d⟩ = (2^τ − 1)·Σ_j z^{2j}.
	delta := z.Mul(sumY).Sub(z.Mul(yNext).Mul(digitMax).Mul(sumZSquares)).Sub(z2.Mul(sumY))

	return &reduction[S]{
		y:        y,
		z:        z,
		yPowers:  yPowers,
		yNext:    yNext,
		zSquares: zSquares,
		d:        d,
		delta:    delta,
	}
}

// reversedYPower returns rev(y^n)_i = y^{n−i}.
func (r *reduction[S]) reversedYPower(i int) S {
	return r.yPowers[len(r.yPowers)-1-i]
}

// reducedStatement computes the wip instance (Â, y) of Appendix F step 3,
//
//	Â = A − ⟨z·1, G⟩ + ⟨d ∘ rev(y^n) + z·1, H⟩ + y^{n+1}·⟨(z²)^m, P⟩ + δ·g,
//
// assembled as A times the commitment under the wip key to
// (δ ‖ −z·1 ‖ d ∘ rev(y^n) + z·1) with zero blinding, times Π_j P_j^{y^{n+1} z^{2j}}.
func reducedStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], a E, red *reduction[S], field algebra.PrimeField[S]) (*wip.Statement[E, S], error) {
	n := params.Length()
	key := params.wip.Key()

	message := make([]S, 0, 2*n+1)
	message = append(message, red.delta)
	negZ := red.z.Neg()
	for range n {
		message = append(message, negZ)
	}
	for i := range n {
		message = append(message, red.d[i].Mul(red.reversedYPower(i)).Add(red.z))
	}
	shiftMessage, err := vecpedersencom.NewMessage(message)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the shift message")
	}
	zeroBlinding, err := vecpedersencom.NewWitness(field.Zero())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the zero blinding")
	}
	shift, err := key.CommitWithWitness(shiftMessage, zeroBlinding)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not compute the shift")
	}

	digitKey, err := params.DigitCommitmentKey()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the digit commitment key")
	}
	aggregated, err := digitKey.CommitmentScalarOp(statement.commitments[0], red.yNext.Mul(red.zSquares[0]))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not scale commitment 0")
	}
	for j := 1; j < len(statement.commitments); j++ {
		scaled, err := digitKey.CommitmentScalarOp(statement.commitments[j], red.yNext.Mul(red.zSquares[j]))
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not scale commitment %d", j)
		}
		aggregated, err = digitKey.CommitmentOp(aggregated, scaled)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not aggregate commitment %d", j)
		}
	}

	aHat, err := vecpedersencom.NewCommitment[E, S](a.Op(shift.Value()).Op(aggregated.Value()))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form Â")
	}
	out, err := wip.NewStatement(aHat, red.y)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the wip statement")
	}
	return out, nil
}

// reducedWitness computes the wip witness (û, v̂, α̂) of Appendix F step 3:
//
//	û = u − z·1,  v̂ = (u − 1) + d ∘ rev(y^n) + z·1,  α̂ = α + y^{n+1}·⟨(z²)^m, γ⟩.
func reducedWitness[S algebra.PrimeFieldElement[S]](red *reduction[S], bits []S, alpha S, blindings []S, field algebra.PrimeField[S]) (*wip.Witness[S], error) {
	n := len(bits)
	one := field.One()
	u := make([]S, n)
	v := make([]S, n)
	for i := range n {
		u[i] = bits[i].Sub(red.z)
		v[i] = bits[i].Sub(one).Add(red.d[i].Mul(red.reversedYPower(i))).Add(red.z)
	}
	alphaHat := alpha
	for j, gamma := range blindings {
		alphaHat = alphaHat.Add(red.yNext.Mul(red.zSquares[j]).Mul(gamma))
	}
	out, err := wip.NewWitness(u, v, alphaHat)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the wip witness")
	}
	return out, nil
}
