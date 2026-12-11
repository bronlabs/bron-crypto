package pdl

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Prover runs the prover role of the PDL argument. It holds the witness and
// the link's secret state, which are secret material.
//
// Message order follows the paper: Round1 yields (c_r, R); Round2 consumes
// the challenge e and yields (z, r_z) together with the range argument's
// first message; Round3 consumes the range argument's challenges and yields
// its second message; RoundN and RoundFinal forward the remaining inner
// rounds.
type Prover[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params      *Parameters[E, S]
	statement   *Statement[E, S]
	witness     *Witness
	link        *link[E, S]
	rangeProver *paillierrange.Prover[E, S]

	// round is the index of the next prover message, starting at 1.
	round int
	first *Round1Message[E, S]
	state *linkState
}

// NewProver constructs a prover. It checks that the witness opens the
// statement with a value in [0, 2^(τ·m)), which only an honest prover can
// satisfy. prng must be cryptographically secure.
func NewProver[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], witness *Witness, prng io.Reader) (*Prover[E, S], error) {
	if params == nil || statement == nil || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters, statement and witness must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	link, err := newLink(params, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot instantiate the link")
	}
	if err := link.validateStatement(statement, witness); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid statement or witness")
	}
	rangeStatement, err := paillierrange.NewStatement(statement.publicKey, statement.ciphertext)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the range statement")
	}
	rangeWitness, err := paillierrange.NewWitness(witness.value, witness.nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the range witness")
	}
	rangeProver, err := paillierrange.NewProver(params.rng, rangeStatement, rangeWitness, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the range prover")
	}
	return &Prover[E, S]{
		params:      params,
		statement:   statement,
		witness:     witness,
		link:        link,
		rangeProver: rangeProver,
		round:       1,
		first:       nil,
		state:       nil,
	}, nil
}

// Round1 produces the first message (c_r, R).
func (p *Prover[E, S]) Round1() (*Round1Message[E, S], error) {
	if p.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but prover expected round %d", p.round)
	}
	if err := p.commit(); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the first message")
	}
	p.round++
	return p.first, nil
}

// Round2 consumes the challenge e, a big-endian integer of the length the
// verifier produced, and produces (z, r_z) together with the range
// argument's first message.
func (p *Prover[E, S]) Round2(challenge []byte) (*Round2Message[E, S], error) {
	if p.round != 2 {
		return nil, ErrRound.WithMessage("running round 2 but prover expected round %d", p.round)
	}
	response, err := p.link.respond(p.statement, p.witness, p.state, challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the response")
	}
	rangeMessage, err := p.rangeProver.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range argument round 1 failed")
	}
	message, err := NewRound2Message(response, rangeMessage)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create round 2 message")
	}
	p.round++
	return message, nil
}

// Round3 consumes the range argument's challenges and produces its second
// message.
func (p *Prover[E, S]) Round3(challenge *paillierrange.Challenge[S]) (*paillierrange.Round2Message[E, S], error) {
	if p.round != 3 {
		return nil, ErrRound.WithMessage("running round 3 but prover expected round %d", p.round)
	}
	message, err := p.rangeProver.Round2(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range argument round 2 failed")
	}
	p.round++
	return message, nil
}

// RoundN forwards a reduction challenge to the range argument.
func (p *Prover[E, S]) RoundN(challenge S) (*wip.ProverMessage[E, S], error) {
	if p.round < 4 {
		return nil, ErrRound.WithMessage("running an inner round but prover expected round %d", p.round)
	}
	message, err := p.rangeProver.RoundN(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner round failed")
	}
	return message, nil
}

// RoundFinal forwards the base challenge to the range argument.
func (p *Prover[E, S]) RoundFinal(challenge S) (*wip.BaseResponse[S], error) {
	if p.round < 4 {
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
// parameters, the statement, (c_r, R), (z, r_z) and the range proof to it.
// The prover must be fresh.
func (p *Prover[E, S]) ProveNonInteractively(tape transcripts.Transcript) (*Proof[E, S], error) {
	if tape == nil {
		return nil, ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if p.round != 1 {
		return nil, ErrRound.WithMessage("non-interactive proving requires a fresh prover")
	}
	bindTranscript(tape, p.params, p.statement)
	if err := p.commit(); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the first message")
	}
	tape.AppendBytes(firstLabel, p.first.Bytes())
	challenge, err := extractChallenge(tape, p.link.challengeBytesLength)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive the challenge")
	}
	response, err := p.link.respond(p.statement, p.witness, p.state, challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the response")
	}
	tape.AppendBytes(responseLabel, response.Bytes())
	rangeProof, err := p.rangeProver.ProveNonInteractively(tape)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("range argument failed")
	}
	p.round = 4
	proof, err := NewProof(p.first, response, rangeProof)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot assemble proof")
	}
	return proof, nil
}

// commit runs the first move of the link.
func (p *Prover[E, S]) commit() error {
	first, state, err := p.link.commit(p.statement)
	if err != nil {
		return errs.Wrap(err).WithMessage("link commitment failed")
	}
	p.first, p.state = first, state
	return nil
}
