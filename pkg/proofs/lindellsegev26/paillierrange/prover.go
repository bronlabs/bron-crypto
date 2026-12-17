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

// Prover runs the prover role of the Paillier range argument. It holds the
// witness, the digit blindings and the consistency Σ-protocol's secret
// state, all of which are secret material.
//
// Message order: Round1 yields the digit commitments, the Σ-protocol
// commitment and the range proof's bit commitment; Round2 consumes both
// challenges and yields the Σ-protocol response together with the first
// inner wip message; RoundN and RoundFinal forward the remaining wip rounds.
type Prover[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params        *Parameters[E, S]
	consistency   *consistency.Protocol[E, S]
	consStatement *consistency.Statement[E, S]
	consWitness   *consistency.Witness[S]
	digits        []*pedersencom.Commitment[E, S]
	rangeProver   *aggrange.Prover[E, S]

	// round is the index of the next prover message, starting at 1.
	round          int
	consCommitment *consistency.Commitment[E, S]
	consState      *consistency.State[S]
}

// NewProver constructs a prover. It commits to the base-2^τ digits of the
// value with fresh blindings and checks that the witness opens the statement
// with a value in [0, 2^(τ·m)), which only an honest prover can satisfy.
// prng must be cryptographically secure.
func NewProver[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement, witness *Witness, prng io.Reader) (*Prover[E, S], error) {
	if params == nil || statement == nil || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters, statement and witness must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	cons, err := params.Consistency(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot instantiate the consistency protocol")
	}
	digitScalars, err := cons.Digits(witness.value)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid witness")
	}
	m := params.Count()
	blindings := make([]S, m)
	digits := make([]*pedersencom.Commitment[E, S], m)
	for j := range m {
		if blindings[j], err = params.field.Random(prng); err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot sample digit blinding %d", j)
		}
		if digits[j], err = params.commit(digitScalars[j], blindings[j]); err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot commit to digit %d", j)
		}
	}
	consStatement, err := consistency.NewStatement(statement.publicKey, statement.ciphertext, digits)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the consistency statement")
	}
	consWitness, err := consistency.NewWitness(witness.value, witness.nonce, blindings)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the consistency witness")
	}
	if err := cons.ValidateStatement(consStatement, consWitness); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid statement or witness")
	}
	rangeStatement, err := aggrange.NewStatement(digits)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the range statement")
	}
	rangeWitness, err := aggrange.NewWitness(digitScalars, blindings)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the range witness")
	}
	rangeProver, err := aggrange.NewProver(params.rng, rangeStatement, rangeWitness, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the range prover")
	}
	return &Prover[E, S]{
		params:         params,
		consistency:    cons,
		consStatement:  consStatement,
		consWitness:    consWitness,
		digits:         digits,
		rangeProver:    rangeProver,
		round:          1,
		consCommitment: nil,
		consState:      nil,
	}, nil
}

// Round1 produces the digit commitments, the Σ-protocol commitment and the
// range proof's bit commitment.
func (p *Prover[E, S]) Round1() (*Round1Message[E, S], error) {
	if p.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but prover expected round %d", p.round)
	}
	if err := p.commit(); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the consistency commitment")
	}
	bits, err := p.rangeProver.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range proof round 1 failed")
	}
	message, err := NewRound1Message(p.digits, p.consCommitment, bits)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create round 1 message")
	}
	p.round++
	return message, nil
}

// Round2 consumes the challenges and produces the Σ-protocol response
// together with the first message of the range proof's inner argument.
func (p *Prover[E, S]) Round2(challenge *Challenge[S]) (*Round2Message[E, S], error) {
	if p.round != 2 {
		return nil, ErrRound.WithMessage("running round 2 but prover expected round %d", p.round)
	}
	if challenge == nil {
		return nil, ErrInvalidArgument.WithMessage("challenge must not be nil")
	}
	// The range prover validates its challenge and advances first, so a
	// rejected range challenge never costs a response on the Σ-protocol
	// masks, and once the range prover has advanced a retry is refused.
	inner, err := p.rangeProver.Round2(challenge.rng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range proof round 2 failed")
	}
	response, err := p.respond(challenge.consistency)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the consistency response")
	}
	message, err := NewRound2Message(response, inner)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create round 2 message")
	}
	p.round++
	return message, nil
}

// RoundN forwards a reduction challenge to the range proof's inner argument.
func (p *Prover[E, S]) RoundN(challenge S) (*wip.ProverMessage[E, S], error) {
	if p.round < 3 {
		return nil, ErrRound.WithMessage("running an inner round but prover expected round %d", p.round)
	}
	message, err := p.rangeProver.RoundN(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner round failed")
	}
	return message, nil
}

// RoundFinal forwards the base challenge to the range proof's inner argument.
func (p *Prover[E, S]) RoundFinal(challenge S) (*wip.BaseResponse[S], error) {
	if p.round < 3 {
		return nil, ErrRound.WithMessage("running the final round but prover expected round %d", p.round)
	}
	response, err := p.rangeProver.RoundFinal(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner final round failed")
	}
	return response, nil
}

// ProveNonInteractively runs the whole argument with every challenge derived
// from tape (Fiat–Shamir). The transcript must already contain whatever
// context the caller wants the proof bound to; the prover appends the
// parameters, the statement, the digit commitments, the Σ-protocol
// transcript and the range proof to it. The prover must be fresh.
func (p *Prover[E, S]) ProveNonInteractively(tape transcripts.Transcript) (*Proof[E, S], error) {
	if tape == nil {
		return nil, ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if p.round != 1 {
		return nil, ErrRound.WithMessage("non-interactive proving requires a fresh prover")
	}
	bindTranscript(tape, p.params, p.consStatement.PublicKey(), p.consStatement.Ciphertext())
	tape.AppendBytes(digitsLabel, digitsBytes(p.digits))
	if err := p.commit(); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the consistency commitment")
	}
	tape.AppendBytes(commitmentLabel, p.consCommitment.Bytes())
	challenge, err := extractChallenge(tape)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive the consistency challenge")
	}
	response, err := p.respond(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the consistency response")
	}
	tape.AppendBytes(responseLabel, response.Bytes())
	rangeProof, err := p.rangeProver.ProveNonInteractively(tape)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range proof failed")
	}
	p.round = 3
	proof, err := NewProof(p.digits, p.consCommitment, response, rangeProof)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot assemble proof")
	}
	return proof, nil
}

// commit runs the first move of the consistency Σ-protocol.
func (p *Prover[E, S]) commit() error {
	commitment, state, err := p.consistency.ComputeProverCommitment(p.consStatement, p.consWitness)
	if err != nil {
		return errs.Wrap(err).WithMessage("consistency commitment failed")
	}
	p.consCommitment, p.consState = commitment, state
	return nil
}

// respond runs the last move of the consistency Σ-protocol.
func (p *Prover[E, S]) respond(challenge sigmaChallenge) (*consistency.Response[S], error) {
	response, err := p.consistency.ComputeProverResponse(p.consStatement, p.consWitness, p.consCommitment, p.consState, challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("consistency response failed")
	}
	return response, nil
}
