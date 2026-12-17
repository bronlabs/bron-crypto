package rvole_softspoken

import (
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
)

// Suite bundles protocol parameters and primitives.
type Suite[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	l     int
	curve curves.Curve[P, B, S]
	field algebra.PrimeField[S]
}

// NewSuite returns a new protocol suite.
func NewSuite[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]](l int, curve curves.Curve[P, B, S]) (*Suite[P, B, S], error) {
	if curve == nil || l <= 0 {
		return nil, ErrValidation.WithMessage("invalid arguments")
	}
	field, ok := curve.ScalarStructure().(algebra.PrimeField[S])
	if !ok {
		return nil, ErrFailed.WithMessage("invalid curve scalar structure")
	}

	s := &Suite[P, B, S]{
		l:     l,
		curve: curve,
		field: field,
	}
	return s, nil
}
