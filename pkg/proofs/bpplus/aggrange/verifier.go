package aggrange

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Verifier runs the verifier role of the aggregated range proof. After the
// challenge (y, z) it reduces to the wip instance and forwards the remaining
// rounds to the inner wip verifier.
type Verifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *Parameters[E, S]
	statement *Statement[E, S]
	field     algebra.PrimeField[S]
	prng      io.Reader

	// round is the index of the next prover message, starting at 1.
	round int
	inner *wip.Verifier[E, S]
}

// NewVerifier constructs a verifier. prng is used to sample challenges in
// the interactive rounds and must be cryptographically secure; it may be nil
// when only VerifyNonInteractively is used.
func NewVerifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], prng io.Reader) (*Verifier[E, S], error) {
	if params == nil || statement == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters and statement must not be nil")
	}
	field, err := validateStatement(params, statement)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inconsistent parameters and statement")
	}
	return &Verifier[E, S]{
		params:    params,
		statement: statement,
		field:     field,
		prng:      prng,
		round:     1,
		inner:     nil,
	}, nil
}

// Round1 consumes the bit commitment and returns the challenge (y, z).
func (v *Verifier[E, S]) Round1(bitCommitment *BitCommitment[E, S]) (*Challenge[S], error) {
	if v.prng == nil {
		return nil, ErrInvalidArgument.WithMessage("interactive rounds require a prng")
	}
	if v.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but verifier expected round %d", v.round)
	}
	nonZero := func(e S) bool { return !e.IsZero() }
	y, err := algebrautils.Random(v.field, v.prng, nonZero)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample y")
	}
	z, err := algebrautils.Random(v.field, v.prng, nonZero)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample z")
	}
	challenge, err := NewChallenge(y, z)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form challenge")
	}
	if err := v.prepare(bitCommitment, challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid bit commitment")
	}
	return challenge, nil
}

// RoundN forwards an inner prover message to the wip verifier and returns
// its challenge.
func (v *Verifier[E, S]) RoundN(message *wip.ProverMessage[E, S]) (S, error) {
	if v.inner == nil {
		return *new(S), ErrRound.WithMessage("running an inner round but verifier expected round %d", v.round)
	}
	challenge, err := v.inner.RoundN(message)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("inner round failed")
	}
	return challenge, nil
}

// Verify forwards the base response to the wip verifier and decides.
func (v *Verifier[E, S]) Verify(response *wip.BaseResponse[S]) error {
	if v.inner == nil {
		return ErrRound.WithMessage("running the final round but verifier expected round %d", v.round)
	}
	if err := v.inner.Verify(response); err != nil {
		return errs.Wrap(err).WithMessage("inner argument rejected")
	}
	return nil
}

// VerifyNonInteractively checks a proof produced by ProveNonInteractively
// against the same transcript context. The verifier must be fresh.
func (v *Verifier[E, S]) VerifyNonInteractively(tape transcripts.Transcript, proof *Proof[E, S]) error {
	if tape == nil {
		return ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if proof == nil {
		return ErrInvalidArgument.WithMessage("proof must not be nil")
	}
	if v.round != 1 {
		return ErrRound.WithMessage("non-interactive verification requires a fresh verifier")
	}
	bindTranscript(tape, v.params, v.statement)
	tape.AppendBytes(bitCommitmentLabel, proof.a.Bytes())
	challenge, err := extractChallenge(tape, v.field)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot derive challenge")
	}
	if err := v.prepare(proof.a, challenge); err != nil {
		return errs.Wrap(err).WithMessage("invalid bit commitment")
	}
	if err := v.inner.VerifyNonInteractively(tape, proof.inner); err != nil {
		return errs.Wrap(err).WithMessage("inner argument rejected")
	}
	return nil
}

// prepare validates the bit commitment, reduces to the wip instance (Â, y)
// and constructs the inner verifier.
func (v *Verifier[E, S]) prepare(bitCommitment *BitCommitment[E, S], challenge *Challenge[S]) error {
	if bitCommitment == nil {
		return ErrInvalidArgument.WithMessage("bit commitment must not be nil")
	}
	if err := validateElement(bitCommitment.a); err != nil {
		return errs.Wrap(err).WithMessage("invalid A")
	}
	if bitCommitment.a.Structure().Name() != v.params.wip.Key().CommitmentGroup().Name() {
		return ErrValidationFailed.WithMessage("A belongs to a different group")
	}
	if err := validateChallenge(challenge, v.field); err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge")
	}
	red := newReduction(v.params, v.field, challenge)
	statement, err := reducedStatement(v.params, v.statement, bitCommitment.a, red, v.field)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot compute the reduced statement")
	}
	inner, err := wip.NewVerifier(v.params.wip, statement, v.prng)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the inner verifier")
	}
	v.inner = inner
	v.round++
	return nil
}
