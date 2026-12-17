package paillierrange

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/aggrange"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Verifier runs the verifier role of the Paillier range argument. It checks
// the consistency Σ-protocol transcript and forwards the range proof rounds
// to an aggrange verifier on the digit commitments.
type Verifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params      *Parameters[E, S]
	statement   *Statement
	prng        io.Reader
	consistency *consistency.Protocol[E, S]

	// round is the index of the next prover message, starting at 1.
	round          int
	consStatement  *consistency.Statement[E, S]
	consCommitment *consistency.Commitment[E, S]
	challenge      sigmaChallenge
	rangeVerifier  *aggrange.Verifier[E, S]
}

// NewVerifier constructs a verifier and checks the public conditions on the
// Paillier modulus. prng must be cryptographically secure and is required
// even for non-interactive verification, because the Σ-protocol's Pedersen
// equations are checked through a random linear combination sampled on each
// verification.
func NewVerifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement, prng io.Reader) (*Verifier[E, S], error) {
	if params == nil || statement == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters and statement must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	cons, err := params.Consistency(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot instantiate the consistency protocol")
	}
	if err := cons.ValidatePublicKey(statement.publicKey); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid statement")
	}
	return &Verifier[E, S]{
		params:         params,
		statement:      statement,
		prng:           prng,
		consistency:    cons,
		round:          1,
		consStatement:  nil,
		consCommitment: nil,
		challenge:      nil,
		rangeVerifier:  nil,
	}, nil
}

// Round1 consumes the digit commitments, the Σ-protocol commitment and the
// bit commitment and returns both challenges.
func (v *Verifier[E, S]) Round1(message *Round1Message[E, S]) (*Challenge[S], error) {
	if v.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but verifier expected round %d", v.round)
	}
	if message == nil {
		return nil, ErrInvalidArgument.WithMessage("message must not be nil")
	}
	challenge := make([]byte, consistency.ChallengeBytesLength)
	if _, err := io.ReadFull(v.prng, challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample the consistency challenge")
	}
	if err := v.prepare(message.digits, message.consistency, challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid round 1 message")
	}
	rangeChallenge, err := v.rangeVerifier.Round1(message.bits)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range proof round 1 failed")
	}
	out, err := NewChallenge(challenge, rangeChallenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create challenge")
	}
	v.round++
	return out, nil
}

// Round2 verifies the Σ-protocol response and forwards the first inner
// message to the range verifier, returning its challenge.
func (v *Verifier[E, S]) Round2(message *Round2Message[E, S]) (S, error) {
	if v.round != 2 {
		return *new(S), ErrRound.WithMessage("running round 2 but verifier expected round %d", v.round)
	}
	if message == nil {
		return *new(S), ErrInvalidArgument.WithMessage("message must not be nil")
	}
	if err := v.consistency.Verify(v.consStatement, v.consCommitment, v.challenge, message.consistency); err != nil {
		return *new(S), errs.Wrap(err).WithMessage("consistency protocol rejected")
	}
	challenge, err := v.rangeVerifier.RoundN(message.inner)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("range proof round failed")
	}
	v.round++
	return challenge, nil
}

// RoundN forwards an inner prover message to the range verifier and returns
// its challenge.
func (v *Verifier[E, S]) RoundN(message *wip.ProverMessage[E, S]) (S, error) {
	if v.round < 3 {
		return *new(S), ErrRound.WithMessage("running an inner round but verifier expected round %d", v.round)
	}
	challenge, err := v.rangeVerifier.RoundN(message)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("inner round failed")
	}
	return challenge, nil
}

// Verify forwards the base response to the range verifier and decides.
func (v *Verifier[E, S]) Verify(response *wip.BaseResponse[S]) error {
	if v.round < 3 {
		return ErrRound.WithMessage("running the final round but verifier expected round %d", v.round)
	}
	if err := v.rangeVerifier.Verify(response); err != nil {
		return errs.Wrap(err).WithMessage("range proof rejected")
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
	bindTranscript(tape, v.params, v.statement.publicKey, v.statement.ciphertext)
	tape.AppendBytes(digitsLabel, digitsBytes(proof.digits))
	tape.AppendBytes(commitmentLabel, proof.commitment.Bytes())
	challenge, err := extractChallenge(tape)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot derive the consistency challenge")
	}
	if err := v.prepare(proof.digits, proof.commitment, challenge); err != nil {
		return errs.Wrap(err).WithMessage("invalid proof")
	}
	if err := v.consistency.Verify(v.consStatement, v.consCommitment, v.challenge, proof.response); err != nil {
		return errs.Wrap(err).WithMessage("consistency protocol rejected")
	}
	tape.AppendBytes(responseLabel, proof.response.Bytes())
	if err := v.rangeVerifier.VerifyNonInteractively(tape, proof.rangeProof); err != nil {
		return errs.Wrap(err).WithMessage("range proof rejected")
	}
	v.round = 3
	return nil
}

// prepare forms the Σ-protocol statement from the received digit
// commitments, records the Σ-protocol commitment and challenge, and
// constructs the range verifier on the digit commitments.
func (v *Verifier[E, S]) prepare(digits []*pedersencom.Commitment[E, S], commitment *consistency.Commitment[E, S], challenge sigmaChallenge) error {
	if commitment == nil {
		return ErrInvalidArgument.WithMessage("commitment must not be nil")
	}
	if len(digits) != v.params.Count() {
		return ErrValidationFailed.WithMessage("message must carry %d digit commitments", v.params.Count())
	}
	consStatement, err := consistency.NewStatement(v.statement.publicKey, v.statement.ciphertext, digits)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot form the consistency statement")
	}
	rangeStatement, err := aggrange.NewStatement(digits)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot form the range statement")
	}
	rangeVerifier, err := aggrange.NewVerifier(v.params.rng, rangeStatement, v.prng)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the range verifier")
	}
	v.consStatement, v.consCommitment, v.challenge, v.rangeVerifier = consStatement, commitment, challenge, rangeVerifier
	return nil
}
