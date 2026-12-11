package softspoken

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// Receiver is the receiver of the random OT extension. It plays the base-OT
// sender, so it holds both seeds of every base OT, expanded by one PRG each
// for the life of the Receiver. On every extension it draws ℓ + Sigma random
// choice bits, sends the correlated-extension columns, answers the consistency
// check and hashes its rows. The sender must run the matching extensions in
// the same order. The seeds must stay secret.
type Receiver struct {
	ctx       *session.Context
	copartyID sharing.ID
	prgs      [][2]*prg
	prng      io.Reader
	failed    bool
}

// NewReceiver builds a receiver from the output of κ = Kappa base OTs run with
// the roles reversed: baseOTSenderOutput must hold exactly κ pairs of seeds.
// The random choice bits of every extension are drawn from prng, which must
// be cryptographically secure.
func NewReceiver(ctx *session.Context, baseOTSenderOutput *ot.SenderOutput, prng io.Reader) (*Receiver, error) {
	copartyID, err := validateSession(ctx)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create SoftSpokenOT receiver")
	}
	if baseOTSenderOutput == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("base OT sender output must not be nil")
	}
	if prng == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	if err := validateBaseCount(baseOTSenderOutput.L()); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create SoftSpokenOT receiver")
	}

	pairs := baseOTSenderOutput.Messages()
	prgs := make([][2]*prg, len(pairs))
	for i := range pairs {
		for c := range byte(2) {
			prgs[i][c], err = newPRG(pairs[i][c], i, c)
			if err != nil {
				return nil, errs.Wrap(err).WithMessage("cannot seed PRG %d of base OT %d", c, i)
			}
		}
	}

	ctx.Transcript().AppendDomainSeparator(protocolDomainSeparator)
	return &Receiver{ctx: ctx, copartyID: copartyID, prgs: prgs, prng: prng, failed: false}, nil
}

// Extend produces ℓ random OTs, ℓ a positive multiple of Sigma at most
// MaxExtension: it draws ℓ' = ℓ + Sigma random choice bits x, runs the
// correlated extension on them, answers the Fiat–Shamir challenge with x̄ and
// t̄¹..t̄^κ and outputs, for j ∈ [ℓ], the choice bit x_j and v_{x_j,j} = H(t_j, j)
// with the hash instance extracted from the transcript once the responses are
// bound to it. Any failure after the PRGs have been read leaves them and the
// transcript ahead of the sender's, so the receiver then refuses every further
// extension.
func (r *Receiver) Extend(l int) (*ot.ReceiverOutput, *RoundExtendP2P, error) {
	if r.failed {
		return nil, nil, ot.ErrRound.WithMessage("receiver aborted in an earlier extension")
	}
	if l <= 0 || l%Sigma != 0 {
		return nil, nil, ot.ErrInvalidArgument.WithMessage("l must be a positive multiple of %d, got %d", Sigma, l)
	}
	if l > MaxExtension {
		return nil, nil, ot.ErrInvalidArgument.WithMessage("l must be at most %d, got %d", MaxExtension, l)
	}

	output, message, err := r.extend(l)
	if err != nil {
		r.failed = true
		return nil, nil, err
	}
	return output, message, nil
}

// extend is the body of Extend after validation; every error it returns
// latches the receiver as failed.
func (r *Receiver) extend(l int) (*ot.ReceiverOutput, *RoundExtendP2P, error) {
	lPrime := l + Sigma
	m := l / Sigma

	x := make(ot.Choices, lPrime/8)
	if _, err := io.ReadFull(r.prng, x); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample choice bits")
	}
	t0, u, err := r.expandColumns(x)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("correlated extension failed")
	}
	r.ctx.Transcript().AppendBytes(uLabel, u...)

	// Consistency check: the challenge is bound to the columns just appended.
	chi, err := extractChallenge(r.ctx.Transcript(), m)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("consistency check")
	}
	xBlocks, err := toBlocks(x)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("consistency check")
	}
	xResponse, err := maskedHash(chi, xBlocks)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("consistency check")
	}
	tResponse := make([]*bf128.FieldElement, len(t0))
	for i, ti := range t0 {
		blocks, err := toBlocks(ti)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("consistency check, column %d", i)
		}
		tResponse[i], err = maskedHash(chi, blocks)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("consistency check, column %d", i)
		}
	}
	appendResponse(r.ctx.Transcript(), xResponse, tResponse)

	// Randomisation of the first ℓ rows; the last Sigma rows only served the check.
	hash, err := extractHash(r.ctx.Transcript())
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("randomisation")
	}
	rows := transposeColumns(t0)
	messages := make([]ot.Block, l)
	for j := range l {
		hash.Hash(&messages[j], &rows[j], uint64(j))
	}
	output, err := ot.NewReceiverOutput(x[:l/8], messages)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot build receiver output")
	}
	return output, &RoundExtendP2P{U: u, XResponse: xResponse, TResponse: tResponse}, nil
}
