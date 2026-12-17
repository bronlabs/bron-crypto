package rvole_softspoken

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot/extension/softspoken"
)

// Round1P2P carries round 1 peer-to-peer messages.
type Round1P2P[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	OtR1 *softspoken.RoundExtendP2P `cbor:"OtR1"`
}

func (m *Round1P2P[P, B, S]) Validate(alice *Alice[P, B, S], from sharing.ID) error {
	if m == nil || alice == nil || m.OtR1 == nil {
		return ErrValidation.WithMessage("missing message")
	}
	if err := m.OtR1.Validate(alice.sender, from); err != nil {
		return errs.Wrap(err).WithMessage("invalid OT extension message")
	}
	if xi := len(m.OtR1.U[0])*8 - softspoken.Sigma; xi != alice.xi {
		return ErrValidation.WithMessage("extension of %d OTs, expected %d", xi, alice.xi)
	}

	return nil
}

// Round2P2P carries round 2 peer-to-peer messages.
type Round2P2P[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	ATilde [][]S  `cbor:"ATilde"`
	Eta    []S    `cbor:"Eta"`
	Mu     []byte `cbor:"Mu"`
}

// Validate checks that from, the identity the session runner authenticated,
// is Bob's counterparty and validates the message payload.
func (r2 *Round2P2P[P, B, S]) Validate(bob *Bob[P, B, S], from sharing.ID) error {
	if r2 == nil || bob == nil {
		return ErrValidation.WithMessage("missing message")
	}
	if from != bob.copartyID {
		return ErrValidation.WithMessage("message from party %d, expected %d", from, bob.copartyID)
	}
	xi, l, rho := bob.xi, bob.suite.l, bob.rho
	if len(r2.ATilde) != xi {
		return ErrValidation.WithMessage("invalid message")
	}
	for _, a := range r2.ATilde {
		if len(a) != (l + rho) {
			return ErrValidation.WithMessage("invalid message")
		}
		for _, aa := range a {
			if utils.IsNil(aa) {
				return ErrValidation.WithMessage("invalid message")
			}
			if aa.Structure().Name() != bob.suite.field.Name() {
				return ErrValidation.WithMessage("invalid message")
			}
		}
	}

	if len(r2.Eta) != rho {
		return ErrValidation.WithMessage("invalid message")
	}
	for _, e := range r2.Eta {
		if utils.IsNil(e) {
			return ErrValidation.WithMessage("invalid message")
		}
		if e.Structure().Name() != bob.suite.field.Name() {
			return ErrValidation.WithMessage("invalid message")
		}
	}

	if len(r2.Mu) != (base.CollisionResistanceBytesCeil) {
		return ErrValidation.WithMessage("invalid message")
	}

	return nil
}
