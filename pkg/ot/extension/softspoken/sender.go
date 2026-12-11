package softspoken

import (
	"crypto/subtle"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// Sender is the sender of the random OT extension. It plays the base-OT
// receiver: its base-OT choice bits are the correlation Δ of every extension
// and its chosen seeds are expanded by one PRG each for the life of the
// Sender. On every extension it correlates the receiver's columns, verifies
// the consistency-check responses and hashes both rows of every OT. Δ and the
// seeds must stay secret; Δ is the same for all extensions by design.
type Sender struct {
	ctx       *session.Context
	copartyID sharing.ID
	delta     ot.Block
	prgs      []*prg
	failed    bool
}

// NewSender builds a sender from the output of κ = Kappa base OTs run with the
// roles reversed: baseOTReceiverOutput must hold exactly κ chosen seeds and
// the κ choice bits that become Δ.
func NewSender(ctx *session.Context, baseOTReceiverOutput *ot.ReceiverOutput) (*Sender, error) {
	copartyID, err := validateSession(ctx)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create SoftSpokenOT sender")
	}
	if baseOTReceiverOutput == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("base OT receiver output must not be nil")
	}
	if err := validateBaseCount(baseOTReceiverOutput.L()); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create SoftSpokenOT sender")
	}

	choices := baseOTReceiverOutput.Choices()
	seeds := baseOTReceiverOutput.Messages()
	prgs := make([]*prg, len(seeds))
	for i := range seeds {
		prgs[i], err = newPRG(seeds[i], i, choices.Bit(i))
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot seed PRG of base OT %d", i)
		}
	}
	var delta ot.Block
	if err := delta.SetBytes(choices); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot build Δ from the base-OT choice bits")
	}

	ctx.Transcript().AppendDomainSeparator(protocolDomainSeparator)
	return &Sender{ctx: ctx, copartyID: copartyID, delta: delta, prgs: prgs, failed: false}, nil
}

// Extend runs one extension on the receiver's message: the correlated
// extension on its columns, the consistency check q̄ⁱ = t̄ⁱ + Δ_i·x̄ for every
// i, evaluated for all i before deciding so that the abort does not reveal
// which column failed, and the randomisation v_{0,j} = H(q_j, j),
// v_{1,j} = H(q_j ⊕ Δ, j) for j ∈ [ℓ] with the hash instance extracted from
// the transcript once the responses are bound to it. A failed check is an
// identifiable abort attributed to the receiver. Any failure after the PRGs
// have been read leaves them and the transcript ahead of the receiver's, so
// the sender then refuses every further extension; a validation failure
// leaves the state untouched and does not.
func (s *Sender) Extend(extend *RoundExtendP2P) (*ot.SenderOutput, error) {
	if s.failed {
		return nil, ot.ErrRound.WithMessage("sender aborted in an earlier extension")
	}
	if extend == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("extend message must not be nil")
	}
	if err := extend.Validate(s, s.copartyID); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid extend message")
	}

	output, err := s.extend(extend)
	if err != nil {
		s.failed = true
		return nil, err
	}
	return output, nil
}

// extend is the body of Extend after validation; every error it returns
// latches the sender as failed.
func (s *Sender) extend(extend *RoundExtendP2P) (*ot.SenderOutput, error) {
	lPrime := len(extend.U[0]) * 8
	l := lPrime - Sigma
	m := l / Sigma

	q, err := s.correlateColumns(extend.U)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("correlated extension failed")
	}
	s.ctx.Transcript().AppendBytes(uLabel, extend.U...)

	// Consistency check, folded over all columns before deciding.
	chi, err := extractChallenge(s.ctx.Transcript(), m)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("consistency check")
	}
	field := bf128.NewField()
	consistent := 1
	for i, qi := range q {
		blocks, err := toBlocks(qi)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("consistency check, column %d", i)
		}
		qResponse, err := maskedHash(chi, blocks)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("consistency check, column %d", i)
		}
		deltaI := uint64((s.delta[i/8] >> (i % 8)) & 0b1)
		expected := field.Select(deltaI, extend.TResponse[i], extend.TResponse[i].Add(extend.XResponse))
		consistent &= subtle.ConstantTimeCompare(qResponse.Bytes(), expected.Bytes())
	}
	if consistent != 1 {
		return nil, base.ErrAbort.WithTag(base.IdentifiableAbortPartyIDTag, s.copartyID).WithMessage("SoftSpokenOT consistency check failed")
	}
	appendResponse(s.ctx.Transcript(), extend.XResponse, extend.TResponse)

	// Randomisation of the first ℓ rows; the last Sigma rows only served the check.
	hash, err := extractHash(s.ctx.Transcript())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("randomisation")
	}
	rows := transposeColumns(q)
	messages := make([][2]ot.Block, l)
	for j := range l {
		messages[j][0] = rows[j]
		messages[j][1].Xor(&rows[j], &s.delta)
		hash.HashPair(&messages[j], &messages[j], uint64(j))
	}
	output, err := ot.NewSenderOutput(messages)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot build sender output")
	}
	return output, nil
}
