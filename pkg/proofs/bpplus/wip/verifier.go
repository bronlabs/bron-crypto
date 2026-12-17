package wip

import (
	"errors"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
	"github.com/bronlabs/bron-crypto/pkg/commitments"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Verifier runs the verifier role of the zk-WIP argument. It records the
// prover's messages and its own challenges and performs a single
// multi-scalar multiplication at the end instead of folding the generators
// round by round.
type Verifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *Parameters[E, S]
	statement *Statement[E, S]
	group     algebra.PrimeGroup[E, S]
	field     algebra.PrimeField[S]
	prng      io.Reader

	// round is the index of the next prover message, starting at 1.
	round int
	// challenges holds the reduction challenges e_1, ..., e_k.
	challenges []S
	reductions []*Reduction[E, S]
	base       *BaseCommitment[E, S]
	// baseChallenge is the challenge to the base commitment.
	baseChallenge S
}

// NewVerifier constructs a verifier. prng is used to sample challenges in
// the interactive rounds and must be cryptographically secure; it may be nil
// when only VerifyNonInteractively is used.
func NewVerifier[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], statement *Statement[E, S], prng io.Reader) (*Verifier[E, S], error) {
	if params == nil || statement == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters and statement must not be nil")
	}
	group, field, err := structuresOf(params, statement)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("inconsistent parameters and statement")
	}
	var nilScalar S
	return &Verifier[E, S]{
		params:        params,
		statement:     statement,
		group:         group,
		field:         field,
		prng:          prng,
		round:         1,
		challenges:    make([]S, 0, params.Depth()),
		reductions:    make([]*Reduction[E, S], 0, params.Depth()),
		base:          nil,
		baseChallenge: nilScalar,
	}, nil
}

// Round consumes a prover message and returns a fresh challenge for it. The
// first Depth messages must be reductions and the following one the base
// commitment.
func (v *Verifier[E, S]) RoundN(message *ProverMessage[E, S]) (S, error) {
	if v.prng == nil {
		return *new(S), ErrInvalidArgument.WithMessage("interactive rounds require a prng")
	}
	if v.round > v.params.Depth()+1 {
		return *new(S), ErrRound.WithMessage("running a message round but verifier expected round %d", v.round)
	}
	challenge, err := algebrautils.Random(v.field, v.prng, func(e S) bool { return !e.IsZero() })
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot sample challenge")
	}
	if err := v.receive(message, challenge); err != nil {
		return *new(S), errs.Wrap(err).WithMessage("invalid prover message")
	}
	return challenge, nil
}

// Verify consumes the base response and checks the argument.
func (v *Verifier[E, S]) Verify(response *BaseResponse[S]) error {
	if v.round != v.params.Depth()+2 {
		return ErrRound.WithMessage("running the final round but verifier expected round %d", v.round)
	}
	if response == nil {
		return ErrInvalidArgument.WithMessage("response must not be nil")
	}
	if err := v.check(response); err != nil {
		return errs.Wrap(err).WithMessage("argument verification failed")
	}
	v.round++
	return nil
}

// VerifyNonInteractively checks a proof produced by ProveNonInteractively
// against the same transcript context. The verifier appends the parameters,
// the statement and the proof messages to tape exactly as the prover did and
// recomputes every challenge. The verifier must be fresh.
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
	if len(proof.reductions) != v.params.Depth() {
		return ErrVerificationFailed.WithMessage("proof has %d reductions but %d are required", len(proof.reductions), v.params.Depth())
	}
	bindTranscript(tape, v.params, v.statement)

	for _, reduction := range proof.reductions {
		message, err := NewReductionMessage(reduction)
		if err != nil {
			return errs.Wrap(err).WithMessage("invalid reduction")
		}
		tape.AppendBytes(messageLabel, message.Bytes())
		challenge, err := extractChallenge(tape, v.field)
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot derive reduction challenge")
		}
		if err := v.receive(message, challenge); err != nil {
			return errs.Wrap(err).WithMessage("invalid reduction message")
		}
	}
	message, err := NewBaseMessage(proof.base)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid base commitment")
	}
	tape.AppendBytes(messageLabel, message.Bytes())
	challenge, err := extractChallenge(tape, v.field)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot derive base challenge")
	}
	if err := v.receive(message, challenge); err != nil {
		return errs.Wrap(err).WithMessage("invalid base commitment message")
	}
	if err := v.Verify(proof.response); err != nil {
		return errs.Wrap(err).WithMessage("proof rejected")
	}
	return nil
}

// receive validates that message has the kind expected in the current round,
// records it together with its challenge, and advances the round.
func (v *Verifier[E, S]) receive(message *ProverMessage[E, S], challenge S) error {
	if message == nil {
		return ErrInvalidArgument.WithMessage("message must not be nil")
	}
	if err := validateChallenge(challenge, v.field); err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge")
	}
	switch {
	case v.round <= v.params.Depth():
		if message.reduction == nil {
			return ErrValidationFailed.WithMessage("round %d expects a reduction message", v.round)
		}
		if err := v.validateElements(message.reduction.l, message.reduction.r); err != nil {
			return errs.Wrap(err).WithMessage("invalid reduction")
		}
		v.reductions = append(v.reductions, message.reduction)
		v.challenges = append(v.challenges, challenge)
	case v.round == v.params.Depth()+1:
		if message.base == nil {
			return ErrValidationFailed.WithMessage("round %d expects a base commitment message", v.round)
		}
		if err := v.validateElements(message.base.a, message.base.b); err != nil {
			return errs.Wrap(err).WithMessage("invalid base commitment")
		}
		v.base = message.base
		v.baseChallenge = challenge
	default:
		return ErrRound.WithMessage("running a message round but verifier expected round %d", v.round)
	}
	v.round++
	return nil
}

func (v *Verifier[E, S]) validateElements(elements ...E) error {
	for i, e := range elements {
		if err := validateElement(e); err != nil {
			return errs.Wrap(err).WithMessage("element %d is invalid", i)
		}
		if e.Structure().Name() != v.group.Name() {
			return ErrValidationFailed.WithMessage("element %d belongs to a different group", i)
		}
	}
	return nil
}

// check evaluates the final verification equation of the base case,
//
//	P̂^{e²} A^{e} B = Ĝ^{r'e} Ĥ^{s'e} g^{r'·y·s'} h^{δ'},
//
// as one vector Pedersen opening under the original key: the folded Ĝ and Ĥ
// are expanded into the original generators, so the right-hand side is the
// commitment to (r'·y·s' ‖ r'e·σ ‖ s'e·τ) with blinding δ', while the
// left-hand side P̂^{e²} A^{e} B is assembled homomorphically from the recorded
// (L_j, R_j, e_j), the statement and the base commitment.
func (v *Verifier[E, S]) check(response *BaseResponse[S]) error {
	n := v.params.Length()
	depth := v.params.Depth()
	if response.rPrime.Structure().Name() != v.field.Name() ||
		response.sPrime.Structure().Name() != v.field.Name() ||
		response.deltaPrime.Structure().Name() != v.field.Name() {

		return ErrValidationFailed.WithMessage("response belongs to a different field")
	}
	yPowers := powers(v.statement.y, n)
	key := v.params.key

	// sigma[i] and tau[i] are the exponents of G_i and H_i in the folded Ĝ and Ĥ.
	one := v.field.FromUint64(1)
	sigma := make([]S, n)
	tau := make([]S, n)
	for i := range n {
		sigma[i], tau[i] = one, one
	}
	target := v.statement.p
	e := v.baseChallenge
	e2 := e.Mul(e)
	for j := range depth {
		ej := v.challenges[j]
		ejInv, err := ej.TryInv()
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot invert reduction challenge %d", j)
		}
		half := n >> (j + 1)
		yHalfInv, err := yPowers[half-1].TryInv()
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot invert y^{m/2} at level %d", j)
		}
		ejYHalfInv := ej.Mul(yHalfInv)
		for i := range n {
			if (i>>(depth-1-j))&1 == 0 {
				sigma[i] = sigma[i].Mul(ejInv)
				tau[i] = tau[i].Mul(ej)
			} else {
				sigma[i] = sigma[i].Mul(ejYHalfInv)
				tau[i] = tau[i].Mul(ejInv)
			}
		}
		// P̂ ← L_j^{e_j²} · P̂ · R_j^{e_j^{-2}}.
		target, err = v.foldTarget(target, v.reductions[j], ej.Mul(ej), ejInv.Mul(ejInv))
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot fold the statement at level %d", j)
		}
	}

	target, err := v.baseTarget(target, e, e2)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot assemble the verification target")
	}
	rPrimeE := response.rPrime.Mul(e)
	sPrimeE := response.sPrime.Mul(e)
	message, err := vecpedersencom.NewMessage(slices.Concat(
		[]S{response.rPrime.Mul(v.statement.y).Mul(response.sPrime)},
		scaled(rPrimeE, sigma),
		scaled(sPrimeE, tau),
	))
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot form the verification message")
	}
	blinding, err := vecpedersencom.NewWitness(response.deltaPrime)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot form the verification witness")
	}
	if err := key.Open(target, message, blinding); err != nil {
		if errors.Is(err, commitments.ErrVerificationFailed) {
			return ErrVerificationFailed.WithMessage("verification equation does not hold")
		}
		return errs.Wrap(err).WithMessage("cannot open the verification target")
	}
	return nil
}

// foldTarget returns L^{e²} · target · R^{e^{-2}}.
func (v *Verifier[E, S]) foldTarget(target *vecpedersencom.Commitment[E, S], reduction *Reduction[E, S], e2, eInv2 S) (*vecpedersencom.Commitment[E, S], error) {
	key := v.params.key
	l, err := vecpedersencom.NewCommitment[E, S](reduction.l)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid L")
	}
	r, err := vecpedersencom.NewCommitment[E, S](reduction.r)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid R")
	}
	lScaled, err := key.CommitmentScalarOp(l, e2)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot scale L")
	}
	rScaled, err := key.CommitmentScalarOp(r, eInv2)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot scale R")
	}
	out, err := key.CommitmentOp(lScaled, target, rScaled)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot combine L, P and R")
	}
	return out, nil
}

// baseTarget returns target^{e²} · A^{e} · B.
func (v *Verifier[E, S]) baseTarget(target *vecpedersencom.Commitment[E, S], e, e2 S) (*vecpedersencom.Commitment[E, S], error) {
	key := v.params.key
	a, err := vecpedersencom.NewCommitment[E, S](v.base.a)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid A")
	}
	b, err := vecpedersencom.NewCommitment[E, S](v.base.b)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid B")
	}
	targetScaled, err := key.CommitmentScalarOp(target, e2)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot scale P̂")
	}
	aScaled, err := key.CommitmentScalarOp(a, e)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot scale A")
	}
	out, err := key.CommitmentOp(targetScaled, aScaled, b)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot combine P̂, A and B")
	}
	return out, nil
}
