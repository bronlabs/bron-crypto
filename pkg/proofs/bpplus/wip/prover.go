package wip

import (
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Prover runs the prover role of the zk-WIP argument. It holds the witness
// and the prover's per-round masks, all of which are secret material.
//
// Message order for n = 2^k: Round1 and RoundN yield k reductions followed by
// the base commitment, each answered by a verifier challenge; RoundFinal
// yields the base response. For n = 1 there are no reductions and Round1
// yields the base commitment directly.
type Prover[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *Parameters[E, S]
	statement *Statement[E, S]
	field     algebra.PrimeField[S]
	prng      io.Reader

	// round is the index of the next prover message, starting at 1.
	round int
	// key is the current (folded) commitment key (g, G, H; h); a, b and
	// alpha are the current (folded) witness.
	key   *vecpedersencom.CommitmentKey[E, S]
	a     []S
	b     []S
	alpha S
	// yPowers[i] = y^{i+1}.
	yPowers []S
	// dL, dR are the masks of the most recent reduction.
	dL S
	dR S
	// r, s, delta, eta are the masks of the base commitment.
	r     S
	s     S
	delta S
	eta   S
}

// NewProver constructs a prover. It checks that the witness opens the
// statement under the parameters, which only an honest prover can satisfy.
// prng must be cryptographically secure: the masks it produces are what makes
// the argument zero-knowledge.
func NewProver[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], witness *Witness[S], prng io.Reader) (*Prover[E, S], error) {
	if params == nil || statement == nil || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters, statement and witness must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	_, field, err := structuresOf(params, statement)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inconsistent parameters and statement")
	}
	n := params.Length()
	if witness.Length() != n {
		return nil, ErrInvalidArgument.WithMessage("witness length %d does not match parameter length %d", witness.Length(), n)
	}
	if witness.alpha.Structure().Name() != field.Name() {
		return nil, ErrInvalidArgument.WithMessage("witness belongs to a different field")
	}
	for i := range n {
		if witness.a[i].Structure().Name() != field.Name() || witness.b[i].Structure().Name() != field.Name() {
			return nil, ErrInvalidArgument.WithMessage("witness entry %d belongs to a different field", i)
		}
	}
	yPowers := powers(statement.y, n)
	message, blinding, err := witnessOpening(witness, yPowers)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the statement opening")
	}
	if err := params.key.Open(statement.p, message, blinding); err != nil {
		return nil, ErrValidationFailed.WithMessage("witness does not open the statement")
	}

	var nilScalar S
	return &Prover[E, S]{
		params:    params,
		statement: statement,
		field:     field,
		prng:      prng,
		round:     1,
		key:       params.key,
		a:         witness.a,
		b:         witness.b,
		alpha:     witness.alpha,
		yPowers:   yPowers,
		dL:        nilScalar,
		dR:        nilScalar,
		r:         nilScalar,
		s:         nilScalar,
		delta:     nilScalar,
		eta:       nilScalar,
	}, nil
}

// Round1 produces the prover's first message: the first reduction when n > 1,
// or the base commitment when n = 1.
func (p *Prover[E, S]) Round1() (*ProverMessage[E, S], error) {
	if p.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but prover expected round %d", p.round)
	}
	message, err := p.nextMessage()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot produce the first message")
	}
	p.round++
	return message, nil
}

// Round consumes the challenge to the previous reduction, folds the instance
// and produces the next message: another reduction while the vectors are
// longer than one, otherwise the base commitment.
func (p *Prover[E, S]) RoundN(challenge S) (*ProverMessage[E, S], error) {
	if p.round < 2 || p.round > p.params.Depth()+1 {
		return nil, ErrRound.WithMessage("running a reduction round but prover expected round %d", p.round)
	}
	if err := validateChallenge(challenge, p.field); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	if err := p.fold(challenge); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot fold the instance")
	}
	message, err := p.nextMessage()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot produce the next message")
	}
	p.round++
	return message, nil
}

// RoundFinal consumes the challenge to the base commitment and produces the
// base response (r', s', δ').
func (p *Prover[E, S]) RoundFinal(challenge S) (*BaseResponse[S], error) {
	if p.round != p.params.Depth()+2 {
		return nil, ErrRound.WithMessage("running the final round but prover expected round %d", p.round)
	}
	if err := validateChallenge(challenge, p.field); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	e2 := challenge.Mul(challenge)
	rPrime := p.r.Add(p.a[0].Mul(challenge))
	sPrime := p.s.Add(p.b[0].Mul(challenge))
	deltaPrime := p.eta.Add(p.delta.Mul(challenge)).Add(p.alpha.Mul(e2))
	response, err := NewBaseResponse(rPrime, sPrime, deltaPrime)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create base response")
	}
	p.round++
	return response, nil
}

// ProveNonInteractively runs the whole argument with every challenge derived
// from tape (multi-round Fiat–Shamir). The transcript must already contain
// whatever context the caller wants the proof bound to; the prover appends
// the parameters, the statement and its own messages to it. The prover must
// be fresh.
func (p *Prover[E, S]) ProveNonInteractively(tape transcripts.Transcript) (*Proof[E, S], error) {
	if tape == nil {
		return nil, ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if p.round != 1 {
		return nil, ErrRound.WithMessage("non-interactive proving requires a fresh prover")
	}
	bindTranscript(tape, p.params, p.statement)

	reductions := make([]*Reduction[E, S], 0, p.params.Depth())
	message, err := p.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("round 1 failed")
	}
	for message.reduction != nil {
		reductions = append(reductions, message.reduction)
		tape.AppendBytes(messageLabel, message.Bytes())
		challenge, err := extractChallenge(tape, p.field)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot derive reduction challenge")
		}
		message, err = p.RoundN(challenge)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("reduction round failed")
		}
	}
	tape.AppendBytes(messageLabel, message.Bytes())
	challenge, err := extractChallenge(tape, p.field)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive base challenge")
	}
	response, err := p.RoundFinal(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("final round failed")
	}
	proof, err := NewProof(reductions, message.base, response)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot assemble proof")
	}
	return proof, nil
}

func (p *Prover[E, S]) nextMessage() (*ProverMessage[E, S], error) {
	if len(p.a) > 1 {
		reduction, err := p.reduce()
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot compute reduction")
		}
		return NewReductionMessage(reduction)
	}
	base, err := p.commitBase()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute base commitment")
	}
	return NewBaseMessage(base)
}

// reduce computes (L, R) for the current instance of length m > 1 as
// commitments under the current key (g, G, H; h), with zeros in the halves
// each cross term does not use:
//
//	L = Com((a_1 ⊙_y b_2 ‖ 0 ‖ y^{-m/2}·a_1 ‖ b_2 ‖ 0); d_L)
//	R = Com(((y^{m/2}·a_2) ⊙_y b_1 ‖ y^{m/2}·a_2 ‖ 0 ‖ 0 ‖ b_1); d_R)
//
// where subscripts 1 and 2 denote the first and second halves of a, b, G and H.
func (p *Prover[E, S]) reduce() (*Reduction[E, S], error) {
	half := len(p.a) / 2
	a1, a2 := p.a[:half], p.a[half:]
	b1, b2 := p.b[:half], p.b[half:]
	yHalf := p.yPowers[half-1]
	yHalfInv, err := yHalf.TryInv()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot invert y^{m/2}")
	}

	var dL, dR S
	if dL, err = p.field.Random(p.prng); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample d_L")
	}
	if dR, err = p.field.Random(p.prng); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample d_R")
	}
	cL := weightedInnerProduct(a1, b2, p.yPowers)
	cR := yHalf.Mul(weightedInnerProduct(a2, b1, p.yPowers))
	zeros := make([]S, half)
	for i := range zeros {
		zeros[i] = p.field.Zero()
	}

	l, err := p.commit(slices.Concat([]S{cL}, zeros, scaled(yHalfInv, a1), b2, zeros), dL)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute L")
	}
	r, err := p.commit(slices.Concat([]S{cR}, scaled(yHalf, a2), zeros, zeros, b1), dR)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute R")
	}
	p.dL, p.dR = dL, dR
	reduction, err := NewReduction(l, r)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create reduction message")
	}
	return reduction, nil
}

// commit computes the vector Pedersen commitment to message with the given
// blinding under the current key.
func (p *Prover[E, S]) commit(message []S, blinding S) (E, error) {
	m, err := vecpedersencom.NewMessage(message)
	if err != nil {
		return *new(E), errs.Wrap(err).WithMessage("cannot form commitment message")
	}
	w, err := vecpedersencom.NewWitness(blinding)
	if err != nil {
		return *new(E), errs.Wrap(err).WithMessage("cannot form commitment witness")
	}
	c, err := p.key.CommitWithWitness(m, w)
	if err != nil {
		return *new(E), errs.Wrap(err).WithMessage("cannot commit")
	}
	return c.Value(), nil
}

// fold halves the instance using the challenge e of the last reduction:
//
//	G' = G_1^{e^{-1}} ∘ G_2^{e·y^{-m/2}},  H' = H_1^{e} ∘ H_2^{e^{-1}}
//	a' = e·a_1 + e^{-1}·y^{m/2}·a_2,       b' = e^{-1}·b_1 + e·b_2
//	α' = e^2·d_L + α + e^{-2}·d_R
//
// The key is folded with CommitmentKey.Fold, which keeps g and h; the
// instance is replaced in place.
func (p *Prover[E, S]) fold(e S) error {
	half := len(p.a) / 2
	eInv, err := e.TryInv()
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot invert challenge")
	}
	yHalf := p.yPowers[half-1]
	yHalfInv, err := yHalf.TryInv()
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot invert y^{m/2}")
	}
	key, err := p.key.Fold([2]S{eInv, e.Mul(yHalfInv)}, [2]S{e, eInv})
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot fold the commitment key")
	}

	eInvYHalf := eInv.Mul(yHalf)
	a := make([]S, half)
	b := make([]S, half)
	for i := range half {
		a[i] = p.a[i].Mul(e).Add(p.a[half+i].Mul(eInvYHalf))
		b[i] = p.b[i].Mul(eInv).Add(p.b[half+i].Mul(e))
	}
	e2 := e.Mul(e)
	eInv2 := eInv.Mul(eInv)
	p.key, p.a, p.b = key, a, b
	p.alpha = p.dL.Mul(e2).Add(p.alpha).Add(p.dR.Mul(eInv2))
	return nil
}

// commitBase computes the base commitment for the length-one instance as two
// commitments under the current key (g, G, H; h):
//
//	A = Com((r·y·b + s·y·a ‖ r ‖ s); δ),  B = Com((r·y·s ‖ 0 ‖ 0); η).
func (p *Prover[E, S]) commitBase() (*BaseCommitment[E, S], error) {
	var err error
	if p.r, err = p.field.Random(p.prng); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample r")
	}
	if p.s, err = p.field.Random(p.prng); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample s")
	}
	if p.delta, err = p.field.Random(p.prng); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample delta")
	}
	if p.eta, err = p.field.Random(p.prng); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample eta")
	}
	y := p.statement.y
	zero := p.field.Zero()
	cross := p.r.Mul(y).Mul(p.b[0]).Add(p.s.Mul(y).Mul(p.a[0]))
	bigA, err := p.commit([]S{cross, p.r, p.s}, p.delta)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute A")
	}
	bigB, err := p.commit([]S{p.r.Mul(y).Mul(p.s), zero, zero}, p.eta)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute B")
	}
	base, err := NewBaseCommitment(bigA, bigB)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create base commitment")
	}
	return base, nil
}

// structuresOf returns the group and scalar field shared by the parameters
// and the statement, or an error if they disagree.
func structuresOf[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S]) (algebra.PrimeGroup[E, S], algebra.PrimeField[S], error) {
	group := params.key.CommitmentGroup()
	field := algebra.StructureMustBeAs[algebra.PrimeField[S]](statement.y.Structure())
	if statement.p.Value().Structure().Name() != group.Name() {
		return nil, nil, ErrInvalidArgument.WithMessage("statement and parameters belong to different groups")
	}
	if group.ScalarStructure().Name() != field.Name() {
		return nil, nil, ErrInvalidArgument.WithMessage("statement weight does not belong to the group's scalar field")
	}
	return group, field, nil
}
