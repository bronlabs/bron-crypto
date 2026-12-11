package vsot

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
)

// Round1P2P carries the sender's B = b·G and the proof of knowledge of b.
type Round1P2P[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	BigB  G                     `cbor:"bigB"`
	Proof compiler.NIZKPoKProof `cbor:"proof"`
}

// Validate checks that senderID, the identity the session runner
// authenticated, is the receiver's counterparty, that B is a present,
// non-identity group element and that a proof is present; the proof itself is
// verified in round 2.
func (m *Round1P2P[G, S]) Validate(receiver *Receiver[G, S], senderID sharing.ID) error {
	if m == nil || receiver == nil {
		return ot.ErrValidation.WithMessage("message and receiver must not be nil")
	}
	if senderID != receiver.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, receiver.copartyID)
	}
	if utils.IsNil(m.BigB) || m.BigB.IsOpIdentity() {
		return ot.ErrValidation.WithMessage("B must not be nil or the identity")
	}
	if len(m.Proof) == 0 {
		return ot.ErrValidation.WithMessage("proof must not be empty")
	}
	return nil
}

// Round2P2P carries the receiver's A_i = a_i·G + ω_i·B, one per OT.
type Round2P2P[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	BigA []G `cbor:"bigA"`
}

// Validate checks that senderID is the sender's counterparty and that the
// message holds exactly L present, non-identity group elements.
func (m *Round2P2P[G, S]) Validate(sender *Sender[G, S], senderID sharing.ID) error {
	if m == nil || sender == nil {
		return ot.ErrValidation.WithMessage("message and sender must not be nil")
	}
	if senderID != sender.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, sender.copartyID)
	}
	if len(m.BigA) != sender.l {
		return ot.ErrValidation.WithMessage("message holds %d elements, expected %d", len(m.BigA), sender.l)
	}
	for i, a := range m.BigA {
		if utils.IsNil(a) || a.IsOpIdentity() {
			return ot.ErrValidation.WithMessage("A_%d must not be nil or the identity", i)
		}
	}
	return nil
}

// Round3P2P carries the sender's ξ_i = H(H(ρ_{0,i})) ⊕ H(H(ρ_{1,i})), one per OT.
type Round3P2P[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	Xi [][]byte `cbor:"xi"`
}

// Validate checks that senderID is the receiver's counterparty and that the
// message holds exactly L digests of DigestSize.
func (m *Round3P2P[G, S]) Validate(receiver *Receiver[G, S], senderID sharing.ID) error {
	if m == nil || receiver == nil {
		return ot.ErrValidation.WithMessage("message and receiver must not be nil")
	}
	if senderID != receiver.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, receiver.copartyID)
	}
	if err := validateDigests(m.Xi, receiver.l, "xi"); err != nil {
		return errs.Wrap(err).WithMessage("invalid round 3 message")
	}
	return nil
}

// Round4P2P carries the receiver's ρ'_i = H(H(ρ_{ω_i,i})) ⊕ ω_i·ξ_i, one per OT.
type Round4P2P[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	RhoPrime [][]byte `cbor:"rhoPrime"`
}

// Validate checks that senderID is the sender's counterparty and that the
// message holds exactly L digests of DigestSize.
func (m *Round4P2P[G, S]) Validate(sender *Sender[G, S], senderID sharing.ID) error {
	if m == nil || sender == nil {
		return ot.ErrValidation.WithMessage("message and sender must not be nil")
	}
	if senderID != sender.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, sender.copartyID)
	}
	if err := validateDigests(m.RhoPrime, sender.l, "rho'"); err != nil {
		return errs.Wrap(err).WithMessage("invalid round 4 message")
	}
	return nil
}

// Round5P2P carries the sender's openings H(ρ_{0,i}) and H(ρ_{1,i}), one pair
// per OT.
type Round5P2P[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	Digest0 [][]byte `cbor:"digest0"`
	Digest1 [][]byte `cbor:"digest1"`
}

// Validate checks that senderID is the receiver's counterparty and that both
// lists hold exactly L digests of DigestSize.
func (m *Round5P2P[G, S]) Validate(receiver *Receiver[G, S], senderID sharing.ID) error {
	if m == nil || receiver == nil {
		return ot.ErrValidation.WithMessage("message and receiver must not be nil")
	}
	if senderID != receiver.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, receiver.copartyID)
	}
	if err := validateDigests(m.Digest0, receiver.l, "digest0"); err != nil {
		return errs.Wrap(err).WithMessage("invalid round 5 message")
	}
	if err := validateDigests(m.Digest1, receiver.l, "digest1"); err != nil {
		return errs.Wrap(err).WithMessage("invalid round 5 message")
	}
	return nil
}
