package aggrange

import (
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Prover runs the prover role of the aggregated range proof. It holds the
// witness, the bit decomposition and the mask of the bit commitment, all of
// which are secret material.
//
// Message order: Round1 yields the bit commitment A, Round2 consumes the
// challenge (y, z) and yields the first message of the inner wip argument,
// and RoundN and RoundFinal forward the remaining wip rounds.
type Prover[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *Parameters[E, S]
	statement *Statement[E, S]
	witness   *Witness[S]
	field     algebra.PrimeField[S]
	prng      io.Reader

	// round is the index of the next prover message, starting at 1.
	round int
	// bits is u, the concatenated bit decompositions of the values; alpha is
	// the mask of the bit commitment a.
	bits  []S
	alpha S
	a     E
	inner *wip.Prover[E, S]
}

// NewProver constructs a prover. It checks that the witness opens the
// statement and that every value lies in [0, 2^τ), which only an honest
// prover can satisfy. prng must be cryptographically secure.
func NewProver[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], witness *Witness[S], prng io.Reader) (*Prover[E, S], error) {
	if params == nil || statement == nil || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters, statement and witness must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	field, err := validateStatement(params, statement)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inconsistent parameters and statement")
	}
	if witness.Count() != params.Count() {
		return nil, ErrInvalidArgument.WithMessage("witness has %d values but the parameters expect %d", witness.Count(), params.Count())
	}
	digitKey, err := params.DigitCommitmentKey()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the digit commitment key")
	}
	for j := range witness.values {
		if witness.values[j].Structure().Name() != field.Name() || witness.blindings[j].Structure().Name() != field.Name() {
			return nil, ErrInvalidArgument.WithMessage("witness entry %d belongs to a different field", j)
		}
		if !fitsInBits(witness.values[j], params.digitBits) {
			return nil, ErrValidationFailed.WithMessage("value %d does not lie in [0, 2^%d)", j, params.digitBits)
		}
		message, err := pedersencom.NewMessage(witness.values[j])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not form message %d", j)
		}
		blinding, err := pedersencom.NewWitness(witness.blindings[j])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not form blinding %d", j)
		}
		if err := digitKey.Open(statement.commitments[j], message, blinding); err != nil {
			return nil, ErrValidationFailed.WithMessage("witness does not open commitment %d", j)
		}
	}

	var nilScalar S
	var nilElement E
	return &Prover[E, S]{
		params:    params,
		statement: statement,
		witness:   witness,
		field:     field,
		prng:      prng,
		round:     1,
		bits:      nil,
		alpha:     nilScalar,
		a:         nilElement,
		inner:     nil,
	}, nil
}

// Round1 produces the bit commitment A = Com((0 ‖ u ‖ u − 1); α) under the
// wip key, where u is the concatenation of the τ-bit decompositions of the
// values.
func (p *Prover[E, S]) Round1() (*BitCommitment[E, S], error) {
	if p.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but prover expected round %d", p.round)
	}
	n := p.params.Length()
	bits := make([]S, 0, n)
	for _, value := range p.witness.values {
		bits = append(bits, digitBits(value, p.params.digitBits, p.field)...)
	}
	one := p.field.One()
	complement := make([]S, n)
	for i := range n {
		complement[i] = bits[i].Sub(one)
	}
	alpha, err := p.field.Random(p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample alpha")
	}
	message, err := vecpedersencom.NewMessage(slices.Concat([]S{p.field.Zero()}, bits, complement))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the bit commitment message")
	}
	blinding, err := vecpedersencom.NewWitness(alpha)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the bit commitment blinding")
	}
	commitment, err := p.params.wip.Key().CommitWithWitness(message, blinding)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the bit commitment")
	}
	out, err := NewBitCommitment[E, S](commitment.Value())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the bit commitment message")
	}
	p.bits, p.alpha, p.a = bits, alpha, commitment.Value()
	p.round++
	return out, nil
}

// Round2 consumes the challenge (y, z), reduces to the wip instance and
// produces the first message of the inner argument.
func (p *Prover[E, S]) Round2(challenge *Challenge[S]) (*wip.ProverMessage[E, S], error) {
	if p.round != 2 {
		return nil, ErrRound.WithMessage("running round 2 but prover expected round %d", p.round)
	}
	if err := p.prepare(challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot reduce to the inner argument")
	}
	message, err := p.inner.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner round 1 failed")
	}
	return message, nil
}

// RoundN forwards a reduction challenge to the inner wip prover.
func (p *Prover[E, S]) RoundN(challenge S) (*wip.ProverMessage[E, S], error) {
	if p.inner == nil {
		return nil, ErrRound.WithMessage("running an inner round but prover expected round %d", p.round)
	}
	message, err := p.inner.RoundN(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner round failed")
	}
	return message, nil
}

// RoundFinal forwards the base challenge to the inner wip prover.
func (p *Prover[E, S]) RoundFinal(challenge S) (*wip.BaseResponse[S], error) {
	if p.inner == nil {
		return nil, ErrRound.WithMessage("running the final round but prover expected round %d", p.round)
	}
	response, err := p.inner.RoundFinal(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner final round failed")
	}
	return response, nil
}

// ProveNonInteractively runs the whole argument with every challenge derived
// from tape (multi-round Fiat–Shamir). The transcript must already contain
// whatever context the caller wants the proof bound to; the prover appends
// the parameters, the statement, the bit commitment and the inner argument to
// it. The prover must be fresh.
func (p *Prover[E, S]) ProveNonInteractively(tape transcripts.Transcript) (*Proof[E, S], error) {
	if tape == nil {
		return nil, ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if p.round != 1 {
		return nil, ErrRound.WithMessage("non-interactive proving requires a fresh prover")
	}
	bindTranscript(tape, p.params, p.statement)
	a, err := p.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("round 1 failed")
	}
	tape.AppendBytes(bitCommitmentLabel, a.Bytes())
	challenge, err := extractChallenge(tape, p.field)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive challenge")
	}
	if err := p.prepare(challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot reduce to the inner argument")
	}
	inner, err := p.inner.ProveNonInteractively(tape)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inner argument failed")
	}
	proof, err := NewProof(a, inner)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot assemble proof")
	}
	return proof, nil
}

// prepare reduces the instance to the wip instance (Â, y) with witness
// (û, v̂, α̂) and constructs the inner prover, whose constructor checks that
// the folded witness opens Â.
func (p *Prover[E, S]) prepare(challenge *Challenge[S]) error {
	if err := validateChallenge(challenge, p.field); err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge")
	}
	red := newReduction(p.params, p.field, challenge)
	statement, err := reducedStatement(p.params, p.statement, p.a, red, p.field)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot compute the reduced statement")
	}
	witness, err := reducedWitness(red, p.bits, p.alpha, p.witness.blindings, p.field)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot compute the reduced witness")
	}
	inner, err := wip.NewProver(p.params.wip, statement, witness, p.prng)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the inner prover")
	}
	p.inner = inner
	p.round++
	return nil
}

// validateStatement checks that the statement matches the parameters and
// returns the scalar field.
func validateStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S]) (algebra.PrimeField[S], error) {
	if statement.Count() != params.Count() {
		return nil, ErrInvalidArgument.WithMessage("statement has %d commitments but the parameters expect %d", statement.Count(), params.Count())
	}
	group := params.wip.Key().CommitmentGroup()
	for j, c := range statement.commitments {
		if c.Value().Structure().Name() != group.Name() {
			return nil, ErrInvalidArgument.WithMessage("commitment %d belongs to a different group", j)
		}
	}
	return params.wip.Key().WitnessGroup(), nil
}
