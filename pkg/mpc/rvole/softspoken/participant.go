package rvole_softspoken

import (
	"encoding/hex"
	"fmt"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/mathutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/rvole"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/extension/softspoken"
)

const (
	transcriptLabel = "BRON_CRYPTO_SOFTSPOKEN_OT_MULTIPLY-"
	aTildeLabel     = "BRON_CRYPTO_SOFTSPOKEN_OT_MULTIPLY-A_TILDE-"
	thetaLabel      = "BRON_CRYPTO_SOFTSPOKEN_OT_MULTIPLY-THETA-"
	muVectorLabel   = "BRON_CRYPTO_SOFTSPOKEN_OT_MULTIPLY-MU_VECTOR-"
	muLabel         = "BRON_CRYPTO_SOFTSPOKEN_OT_MULTIPLY-MU-"
)

type participant[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	ctx       *session.Context
	copartyID sharing.ID
	suite     *Suite[P, B, S]
	xi        int
	rho       int
	prng      io.Reader
	round     int
}

// Alice represents the sender party.
type Alice[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	participant[P, B, S]

	sender *softspoken.Sender
	g      []S
	alpha  [][2][]S
}

// Bob represents the receiver party.
type Bob[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	participant[P, B, S]

	receiver *softspoken.Receiver
	g        []S
	beta     []byte
	gamma    [][]S
}

func newParticipant[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, suite *Suite[P, B, S], prng io.Reader, initialRound int) (*participant[P, B, S], error) {
	if suite == nil || prng == nil || ctx == nil {
		return nil, ErrNil.WithMessage("argument")
	}
	if ctx.Quorum().Size() != 2 {
		return nil, ErrValidation.WithMessage("invalid quorum size")
	}

	// κ = |q| of DKLs23 Protocol 5.2, taken as the encoded size of a field
	// element, which is at least the bit length of q and so only ever
	// over-provisions ξ and ρ (528 rather than 521 for P-521).
	kappa := suite.field.ElementSize() * 8
	xi := rvole.OTCount(kappa)
	// ρ = ⌈|q|/λ_c⌉ (DKLs23 Protocol 5.2) is the number of masking columns â
	// appended to Alice's input: the check compresses the ℓ input columns into
	// ρ random combinations θ, each masked by one â_k, so the ρ check
	// equations bind every row to the same input without revealing it.
	rho := mathutils.CeilDiv(kappa, base.ComputationalSecurityBits)
	// ρ = 1, which the formula gives for fields of at most λ_c bits, is only
	// proven sound when log q ≥ λ_c + 2·log ξ (Asharov26, Claim B.8), which
	// such fields violate; they are outside the proven regime and rejected.
	if rho < 2 {
		return nil, ErrValidation.WithMessage("field of %d bits is too small for the rVOLE check, need more than %d", kappa, base.ComputationalSecurityBits)
	}

	copartyID := slices.Collect(ctx.OtherPartiesOrdered())[0]
	sessionID := ctx.SessionID()
	ctx.Transcript().AppendDomainSeparator(fmt.Sprintf("%s-%s", transcriptLabel, hex.EncodeToString(sessionID[:])))
	return &participant[P, B, S]{
		ctx:       ctx,
		copartyID: copartyID,
		suite:     suite,
		xi:        xi,
		rho:       rho,
		prng:      prng,
		round:     initialRound,
	}, nil
}

// NewAlice returns a new Alice participant.
func NewAlice[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, suite *Suite[P, B, S], seeds *ot.ReceiverOutput, prng io.Reader) (*Alice[P, B, S], error) {
	p, err := newParticipant(ctx, suite, prng, 2)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create participant / gadget vector")
	}
	// One OT per row: the ℓ + ρ elements of a row are expanded from the single
	// output of that OT, so Bob cannot pick a different choice bit per column.
	sender, err := softspoken.NewSender(ctx, seeds)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create sender")
	}
	gadget, err := p.generateGadgetVector(ctx.HolderID(), p.copartyID)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create gadget vector")
	}

	//nolint:exhaustruct // lazy initialisation
	alice := &Alice[P, B, S]{
		participant: *p,
		sender:      sender,
		g:           gadget,
	}
	return alice, nil
}

// NewBob returns a new Bob participant.
func NewBob[P curves.Point[P, B, S], B algebra.FieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, suite *Suite[P, B, S], seeds *ot.SenderOutput, prng io.Reader) (*Bob[P, B, S], error) {
	p, err := newParticipant(ctx, suite, prng, 1)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create participant / gadget vector")
	}
	receiver, err := softspoken.NewReceiver(ctx, seeds, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create receiver")
	}
	gadget, err := p.generateGadgetVector(p.copartyID, ctx.HolderID())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create gadget vector")
	}

	//nolint:exhaustruct // lazy initialisation
	bob := &Bob[P, B, S]{
		participant: *p,
		receiver:    receiver,
		g:           gadget,
	}
	return bob, nil
}

// generateGadgetVector derives g from the session identifier and the roles
// alone, on a standalone transcript, so that no message exchanged on the
// session, in particular none of the OT messages, can influence it.
func (p *participant[P, B, S]) generateGadgetVector(aliceID, bobID sharing.ID) ([]S, error) {
	sessionID := p.ctx.SessionID()
	gadget, err := rvole.DeriveGadget(p.suite.field, sessionID[:], aliceID, bobID, p.suite.l, p.xi)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("deriving gadget vector")
	}
	return gadget, nil
}

// validateInput checks that a holds exactly ℓ non-nil elements of the suite's
// field. It runs before the OT step so that a bad input never consumes the
// participant's OT state.
func (p *participant[P, B, S]) validateInput(a []S) error {
	if len(a) != p.suite.l {
		return ErrValidation.WithMessage("input holds %d elements, expected %d", len(a), p.suite.l)
	}
	for i, ai := range a {
		if utils.IsNil(ai) {
			return ErrValidation.WithMessage("input element %d is nil", i)
		}
		if ai.Structure().Name() != p.suite.field.Name() {
			return ErrValidation.WithMessage("input element %d is of %s, expected %s", i, ai.Structure().Name(), p.suite.field.Name())
		}
	}
	return nil
}
