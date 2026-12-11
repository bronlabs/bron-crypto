package rvole_bbot

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot/base/mrr21"
)

// Round1P2P carries round 1 peer-to-peer messages: Alice's base-OT sender
// message m_S.
type Round1P2P[GE algebra.PrimeGroupElement[GE, SE], SE algebra.PrimeFieldElement[SE]] struct {
	OtR1 *mrr21.SenderRound1P2P[GE, SE] `cbor:"OtR1"`
}

func (m *Round1P2P[GE, SE]) Validate(bob *Bob[GE, SE], from sharing.ID) error {
	if m == nil || bob == nil || m.OtR1 == nil {
		return ErrValidation.WithMessage("missing message")
	}
	if err := m.OtR1.Validate(bob.receiver, from); err != nil {
		return errs.Wrap(err).WithMessage("invalid OT round 1 message")
	}

	return nil
}

// Round2P2P carries round 2 peer-to-peer messages: Bob's base-OT receiver
// message, the ξ programmed POPFs.
type Round2P2P[GE algebra.PrimeGroupElement[GE, SE], SE algebra.PrimeFieldElement[SE]] struct {
	OtR2 *mrr21.ReceiverRound1P2P[GE, SE] `cbor:"OtR2"`
}

func (m *Round2P2P[GE, SE]) Validate(alice *Alice[GE, SE], from sharing.ID) error {
	if m == nil || alice == nil || m.OtR2 == nil {
		return ErrValidation.WithMessage("missing message")
	}
	if err := m.OtR2.Validate(alice.sender, from); err != nil {
		return errs.Wrap(err).WithMessage("invalid OT round 2 message")
	}

	return nil
}

// Round3P2P carries round 3 peer-to-peer messages.
type Round3P2P[GE algebra.PrimeGroupElement[GE, SE], SE algebra.PrimeFieldElement[SE]] struct {
	ATilde [][]SE `cbor:"aTilde"`
	Eta    []SE   `cbor:"eta"`
	Mu     []byte `cbor:"mu"`
}

// Validate checks that from, the identity the session runner authenticated,
// is Bob's counterparty and validates the message payload dimensions.
func (r3 *Round3P2P[GE, SE]) Validate(bob *Bob[GE, SE], from sharing.ID) error {
	if r3 == nil || bob == nil {
		return ErrValidation.WithMessage("missing message")
	}
	if from != bob.copartyID {
		return ErrValidation.WithMessage("message from party %d, expected %d", from, bob.copartyID)
	}
	xi, l, rho := bob.xi, bob.suite.l, bob.rho
	if len(r3.ATilde) != xi {
		return ErrValidation.WithMessage("invalid ATilde length")
	}
	for _, a := range r3.ATilde {
		if len(a) != (l + rho) {
			return ErrValidation.WithMessage("invalid ATilde row length")
		}
		for _, v := range a {
			if utils.IsNil(v) {
				return ErrValidation.WithMessage("invalid ATilde entry")
			}
			if v.Structure().Name() != bob.suite.field.Name() {
				return ErrValidation.WithMessage("invalid ATilde entry structure")
			}
		}
	}
	if len(r3.Eta) != rho {
		return ErrValidation.WithMessage("invalid Eta length")
	}
	for _, eta := range r3.Eta {
		if utils.IsNil(eta) {
			return ErrValidation.WithMessage("invalid Eta entry")
		}
		if eta.Structure().Name() != bob.suite.field.Name() {
			return ErrValidation.WithMessage("invalid Eta entry structure")
		}
	}
	if len(r3.Mu) != base.CollisionResistanceBytesCeil {
		return ErrValidation.WithMessage("invalid Mu length")
	}
	return nil
}
