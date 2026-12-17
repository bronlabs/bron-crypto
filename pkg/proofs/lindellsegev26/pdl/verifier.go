package pdl

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Verifier runs the verifier role of the PDL argument. It checks the link
// transcript and forwards the range argument rounds to a paillierrange
// verifier on (N, c_key).
type Verifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params        *Parameters[E, S]
	statement     *Statement[E, S]
	prng          io.Reader
	link          *link[E, S]
	rangeVerifier *paillierrange.Verifier[E, S]

	// round is the index of the next prover message, starting at 1.
	round     int
	first     *Round1Message[E, S]
	challenge []byte
}

// NewVerifier constructs a verifier and checks the public conditions on the
// Paillier modulus. prng must be cryptographically secure; it supplies the
// interactive challenges and the range argument's batching coefficients.
func NewVerifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], prng io.Reader) (*Verifier[E, S], error) {
	if params == nil || statement == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters and statement must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	link, err := newLink(params, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot instantiate the link")
	}
	if err := link.validatePublicKey(statement.publicKey); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid statement")
	}
	rangeStatement, err := paillierrange.NewStatement(statement.publicKey, statement.ciphertext)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the range statement")
	}
	rangeVerifier, err := paillierrange.NewVerifier(params.rng, rangeStatement, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the range verifier")
	}
	return &Verifier[E, S]{
		params:        params,
		statement:     statement,
		prng:          prng,
		link:          link,
		rangeVerifier: rangeVerifier,
		round:         1,
		first:         nil,
		challenge:     nil,
	}, nil
}

// Round1 consumes (c_r, R) and returns the challenge e, a uniformly random
// big-endian integer of ⌊(⌈log2 q⌉ − 1)/8⌋ bytes.
func (v *Verifier[E, S]) Round1(first *Round1Message[E, S]) ([]byte, error) {
	if v.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but verifier expected round %d", v.round)
	}
	if first == nil {
		return nil, ErrInvalidArgument.WithMessage("round 1 message must not be nil")
	}
	challenge := make([]byte, v.link.challengeBytesLength)
	if _, err := io.ReadFull(v.prng, challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample the challenge")
	}
	v.first, v.challenge = first, challenge
	v.round++
	return challenge, nil
}

// Round2 verifies (z, r_z) and forwards the range argument's first message,
// returning its challenges.
func (v *Verifier[E, S]) Round2(message *Round2Message[E, S]) (*paillierrange.Challenge[S], error) {
	if v.round != 2 {
		return nil, ErrRound.WithMessage("running round 2 but verifier expected round %d", v.round)
	}
	if message == nil {
		return nil, ErrInvalidArgument.WithMessage("message must not be nil")
	}
	if err := v.link.verify(v.statement, v.first, v.challenge, message.response); err != nil {
		return nil, errs.Wrap(err).WithMessage("link rejected")
	}
	challenge, err := v.rangeVerifier.Round1(message.rng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range argument round 1 failed")
	}
	v.round++
	return challenge, nil
}

// Round3 forwards the range argument's second message and returns the first
// inner challenge.
func (v *Verifier[E, S]) Round3(message *paillierrange.Round2Message[E, S]) (S, error) {
	if v.round != 3 {
		return *new(S), ErrRound.WithMessage("running round 3 but verifier expected round %d", v.round)
	}
	challenge, err := v.rangeVerifier.Round2(message)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("range argument round 2 failed")
	}
	v.round++
	return challenge, nil
}

// RoundN forwards an inner prover message to the range argument and returns
// its challenge.
func (v *Verifier[E, S]) RoundN(message *wip.ProverMessage[E, S]) (S, error) {
	if v.round < 4 {
		return *new(S), ErrRound.WithMessage("running an inner round but verifier expected round %d", v.round)
	}
	challenge, err := v.rangeVerifier.RoundN(message)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("inner round failed")
	}
	return challenge, nil
}

// Verify forwards the base response to the range argument and decides.
func (v *Verifier[E, S]) Verify(response *wip.BaseResponse[S]) error {
	if v.round < 4 {
		return ErrRound.WithMessage("running the final round but verifier expected round %d", v.round)
	}
	if err := v.rangeVerifier.Verify(response); err != nil {
		return errs.Wrap(err).WithMessage("range argument rejected")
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
	tape.AppendBytes(firstLabel, proof.first.Bytes())
	challenge, err := extractChallenge(tape, v.link.challengeBytesLength)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot derive the challenge")
	}
	if err := v.link.verify(v.statement, proof.first, challenge, proof.response); err != nil {
		return errs.Wrap(err).WithMessage("link rejected")
	}
	tape.AppendBytes(responseLabel, proof.response.Bytes())
	if err := v.rangeVerifier.VerifyNonInteractively(tape, proof.rangeProof); err != nil {
		return errs.Wrap(err).WithMessage("range argument rejected")
	}
	v.first, v.challenge = proof.first, challenge
	v.round = 4
	return nil
}
