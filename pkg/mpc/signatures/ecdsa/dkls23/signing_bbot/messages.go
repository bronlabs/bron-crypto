package signing_bbot

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/hashcom"
	rvole_bbot "github.com/bronlabs/bron-crypto/pkg/mpc/rvole/bbot"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/dkls23"
)

// Round1Broadcast carries round 1 broadcast messages.
type Round1Broadcast[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	BigRCommitment hashcom.Commitment `cbor:"bigRCommitment"`
}

func (m *Round1Broadcast[P, B, S]) Validate(_ *Cosigner[P, B, S], _ sharing.ID) error {
	if m == nil {
		return dkls23.ErrNil.WithMessage("missing fields in Round1Broadcast message")
	}
	if m.BigRCommitment == [hashcom.DigestSize]byte{} {
		return dkls23.ErrNil.WithMessage("missing BigRCommitment")
	}

	return nil
}

// Round1P2P carries round 1 peer-to-peer messages.
type Round1P2P[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	MulR1 *rvole_bbot.Round1P2P[P, S] `cbor:"mulR1"`
}

func (m *Round1P2P[P, B, S]) Validate(p *Cosigner[P, B, S], from sharing.ID) error {
	if m == nil || m.MulR1 == nil {
		return dkls23.ErrNil.WithMessage("missing fields in Round1P2P message")
	}
	bob, ok := p.state.bobMul[from]
	if !ok {
		return dkls23.ErrNil.WithMessage("missing bob")
	}
	if err := m.MulR1.Validate(bob, from); err != nil {
		return errs.Wrap(err).WithMessage("invalid rVOLE round 1 message")
	}

	return nil
}

// Round2Broadcast carries round 2 broadcast messages.
type Round2Broadcast[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	BigR        P               `cbor:"bigR"`
	BigRWitness hashcom.Witness `cbor:"bigRWitness"`
}

func (m *Round2Broadcast[P, B, S]) Validate(_ *Cosigner[P, B, S], _ sharing.ID) error {
	if m == nil || utils.IsNil(m.BigR) {
		return dkls23.ErrNil.WithMessage("missing fields in Round2Broadcast message")
	}
	if m.BigRWitness == [hashcom.DigestSize]byte{} {
		return dkls23.ErrNil.WithMessage("missing BigRWitness")
	}
	if m.BigR.IsZero() || !m.BigR.IsTorsionFree() {
		return dkls23.ErrValidationFailed.WithMessage("invalid BigR")
	}

	return nil
}

// Round2P2P carries round 2 peer-to-peer messages.
type Round2P2P[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	MulR2 *rvole_bbot.Round2P2P[P, S] `cbor:"mulR2"`
}

func (m *Round2P2P[P, B, S]) Validate(p *Cosigner[P, B, S], from sharing.ID) error {
	if m == nil || m.MulR2 == nil {
		return dkls23.ErrNil.WithMessage("missing fields in Round2P2P message")
	}
	alice, ok := p.state.aliceMul[from]
	if !ok {
		return dkls23.ErrNil.WithMessage("missing alice")
	}
	if err := m.MulR2.Validate(alice, from); err != nil {
		return errs.Wrap(err).WithMessage("invalid rVOLE round 2 message")
	}

	return nil
}

// Round3Broadcast carries round 3 broadcast messages.
type Round3Broadcast[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	Pk P `cbor:"pk"`
}

func (m *Round3Broadcast[P, B, S]) Validate(_ *Cosigner[P, B, S], _ sharing.ID) error {
	if m == nil || utils.IsNil(m.Pk) {
		return dkls23.ErrNil.WithMessage("missing fields in Round3Broadcast message")
	}
	if m.Pk.IsZero() || !m.Pk.IsTorsionFree() {
		return dkls23.ErrValidationFailed.WithMessage("invalid Pk")
	}

	return nil
}

// Round3P2P carries round 3 peer-to-peer messages.
type Round3P2P[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	MulR3 *rvole_bbot.Round3P2P[P, S] `cbor:"mulR3"`

	GammaU P `cbor:"gammaU"`
	GammaV P `cbor:"gammaV"`
	Psi    S `cbor:"psi"`
}

func (m *Round3P2P[P, B, S]) Validate(p *Cosigner[P, B, S], from sharing.ID) error {
	if m == nil || m.MulR3 == nil || utils.IsNil(m.GammaU) || utils.IsNil(m.GammaV) || utils.IsNil(m.Psi) {
		return dkls23.ErrNil.WithMessage("missing fields in Round3P2P message")
	}
	bob, ok := p.state.bobMul[from]
	if !ok {
		return dkls23.ErrNil.WithMessage("missing bob")
	}
	if err := m.MulR3.Validate(bob, from); err != nil {
		return errs.Wrap(err).WithMessage("invalid rVOLE round 3 message")
	}
	if m.GammaU.IsZero() || !m.GammaU.IsTorsionFree() {
		return dkls23.ErrValidationFailed.WithMessage("invalid gamma u")
	}
	if m.GammaV.IsZero() || !m.GammaV.IsTorsionFree() {
		return dkls23.ErrValidationFailed.WithMessage("invalid gamma v")
	}
	if m.Psi.IsZero() {
		return dkls23.ErrValidationFailed.WithMessage("invalid psi")
	}

	return nil
}
