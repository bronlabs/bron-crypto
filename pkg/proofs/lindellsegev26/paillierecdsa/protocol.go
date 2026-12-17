package paillierecdsa

import (
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
)

// ComputeProverCommitment generates the prover's first message: integer
// commitments W_i = g^{w_i} h^{r_{W_i}} to the witnesses, integer commitments
// W'_i = g^{w'_i} h^{r'_{W_i}} to fresh masks, the points G' = w'_1·R2 and
// Q'_2 = w'_2·R2, and the mask ciphertext
// c'_enc = Enc_N(w'_1·m' + w'_2·r + w'_3·q; r_enc) ⊕ (w'_1 ⊙ c'_key).
func (p *Protocol[E, S]) ComputeProverCommitment(statement *Statement[E, S], witness *Witness[S]) (*Commitment[E, S], *State, error) {
	if err := p.ValidateStatement(statement, witness); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid statement or witness")
	}
	values, err := witnessValues(witness)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid witness")
	}

	witnessCommitments := make([]*intcom.Commitment, witnessCount)
	maskCommitments := make([]*intcom.Commitment, witnessCount)
	masks := make([]*num.Int, witnessCount)
	blindings := make([]*intcom.Witness, witnessCount)
	maskBlindings := make([]*intcom.Witness, witnessCount)
	for i := range witnessCount {
		blindings[i], err = p.sampleBlinding(p.blindingRange)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample commitment randomness %d", i)
		}
		witnessCommitments[i], err = p.commit(values[i], blindings[i])
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot commit to witness %d", i)
		}
		masks[i], err = num.Z().Random(num.Z().Zero(), p.maskRanges[i], p.prng)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample mask %d", i)
		}
		maskBlindings[i], err = p.sampleBlinding(p.blindingMaskRange)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample mask randomness %d", i)
		}
		maskCommitments[i], err = p.commit(masks[i], maskBlindings[i])
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot commit to mask %d", i)
		}
	}

	nonce, err := statement.publicKey.SampleNonce(p.prng)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample the mask nonce")
	}
	ciphertextMask, err := encryptCombination(statement.publicKey, statement.scaledKeyCiphertext, statement.message, statement.r, p.order, masks, nonce)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot encrypt the masks")
	}
	commitment, err := NewCommitment(
		witnessCommitments,
		maskCommitments,
		statement.noncePoint.ScalarOp(p.scalar(masks[0])),
		statement.noncePoint.ScalarOp(p.scalar(masks[1])),
		ciphertextMask,
	)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create commitment")
	}
	state, err := NewState(masks, blindings, maskBlindings, nonce)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create state")
	}
	return commitment, state, nil
}

// ComputeProverResponse computes w”_i = w'_i + e·w_i and
// r”_{W_i} = r'_{W_i} + e·r_{W_i} over the integers, and
// r”_enc = r_enc·w4^e modulo N.
func (p *Protocol[E, S]) ComputeProverResponse(statement *Statement[E, S], witness *Witness[S], commitment *Commitment[E, S], state *State, challenge sigma.ChallengeBytes) (*Response, error) {
	if err := p.ValidateStatement(statement, witness); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid statement or witness")
	}
	if commitment == nil || state == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment and state must not be nil")
	}
	e, _, err := p.parseChallenge(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	values, err := witnessValues(witness)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid witness")
	}
	responses := make([]*num.Int, witnessCount)
	blindings := make([]*intcom.Witness, witnessCount)
	for i := range witnessCount {
		responses[i] = state.masks[i].Add(e.Mul(values[i]))
		blindings[i], err = intcom.NewWitness(state.maskBlindings[i].Value().Add(e.Mul(state.blindings[i].Value())))
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot form response randomness %d", i)
		}
	}
	scaled, err := statement.publicKey.NonceScalarOp(witness.nonce, e)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot raise the witness nonce")
	}
	nonce, err := statement.publicKey.NonceOp(state.nonce, scaled)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot combine nonces")
	}
	response, err := NewResponse(responses, blindings, nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create response")
	}
	return response, nil
}

// Verify runs the verifier's checks of Appendix D.2, step 6: group
// membership of every element, 0 ≤ w”_1, w”_2 < q·2^(κs+κc+1),
// 0 ≤ w”_3 < MaskBound·2^(κs+κc+1), 0 ≤ r”_{W_i} < BlindingBound (an
// addition to the paper that caps the verifier's work before any
// exponentiation), the curve equations w”_1·R2 = e·G + G' and
// w”_2·R2 = e·Q2 + Q'_2, the integer-commitment equations
// g^{w”_i} h^{r”_{W_i}} = W'_i·W_i^e, and the Paillier equation
// Enc_N(w”_1·m' + w”_2·r + w”_3·q; r”_enc) ⊕ (w”_1 ⊙ c'_key) = (e ⊙ c) ⊕ c'_enc.
func (p *Protocol[E, S]) Verify(statement *Statement[E, S], commitment *Commitment[E, S], challenge sigma.ChallengeBytes, response *Response) error {
	if statement == nil || commitment == nil || response == nil {
		return ErrInvalidArgument.WithMessage("statement, commitment and response must not be nil")
	}
	e, eScalar, err := p.parseChallenge(challenge)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge")
	}
	if err := p.ValidatePublicKey(statement.publicKey); err != nil {
		return errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	if err := p.validateElements(statement, commitment, response); err != nil {
		return errs.Wrap(err).WithMessage("invalid transcript elements")
	}
	for i, value := range response.values {
		if value.IsNegative() || !value.Compare(p.responseBounds[i]).IsLessThan() {
			return ErrVerificationFailed.WithMessage("response %d is out of range", i)
		}
	}
	for i, blinding := range response.blindings {
		if blinding.Value().IsNegative() || !blinding.Value().Compare(p.blindingBound).IsLessThan() {
			return ErrVerificationFailed.WithMessage("response blinding %d is out of range", i)
		}
	}

	// Curve equations.
	generatorSide := p.generator.ScalarOp(eScalar).Op(commitment.generatorMask)
	if !statement.noncePoint.ScalarOp(p.scalar(response.values[0])).Equal(generatorSide) {
		return ErrVerificationFailed.WithMessage("generator equation does not hold")
	}
	shareSide := statement.sharePoint.ScalarOp(eScalar).Op(commitment.shareMask)
	if !statement.noncePoint.ScalarOp(p.scalar(response.values[1])).Equal(shareSide) {
		return ErrVerificationFailed.WithMessage("share equation does not hold")
	}

	// Integer-commitment equations.
	for i := range witnessCount {
		opened, err := p.commit(response.values[i], response.blindings[i])
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot recommit response %d", i)
		}
		scaled, err := p.key.CommitmentScalarOp(commitment.witnessCommitments[i], e)
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot scale witness commitment %d", i)
		}
		expected, err := p.key.CommitmentOp(commitment.maskCommitments[i], scaled)
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot combine commitments %d", i)
		}
		if !opened.Equal(expected) {
			return ErrVerificationFailed.WithMessage("integer-commitment equation %d does not hold", i)
		}
	}

	// Paillier equation.
	encrypted, err := encryptCombination(statement.publicKey, statement.scaledKeyCiphertext, statement.message, statement.r, p.order, response.values, response.nonce)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot re-encrypt the response")
	}
	scaled, err := statement.publicKey.CiphertextScalarOp(statement.ciphertext, e)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot scale the ciphertext")
	}
	expected, err := statement.publicKey.CiphertextOp(scaled, commitment.ciphertextMask)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot combine ciphertexts")
	}
	if !encrypted.Equal(expected) {
		return ErrVerificationFailed.WithMessage("Paillier equation does not hold")
	}
	return nil
}

// RunSimulator produces an accepting transcript for the challenge without
// the witness: the W_i are commitments to zero, the responses are sampled
// uniformly from the mask ranges of w'_i (not from the verifier's wider
// response bounds, which would put the simulated and honest transcripts at
// statistical distance about 1/2), and the first message is solved for:
// W'_i = g^{w”_i} h^{r”_{W_i}} W_i^{-e}, G' = w”_1·R2 − e·G,
// Q'_2 = w”_2·R2 − e·Q2 and c'_enc = Enc_N(…; r”_enc) ⊕ (w”_1 ⊙ c'_key) ⊖ (e ⊙ c).
func (p *Protocol[E, S]) RunSimulator(statement *Statement[E, S], challenge sigma.ChallengeBytes) (*Commitment[E, S], *Response, error) {
	if statement == nil {
		return nil, nil, ErrInvalidArgument.WithMessage("statement must not be nil")
	}
	e, eScalar, err := p.parseChallenge(challenge)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	if err := p.ValidatePublicKey(statement.publicKey); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid Paillier public key")
	}

	witnessCommitments := make([]*intcom.Commitment, witnessCount)
	maskCommitments := make([]*intcom.Commitment, witnessCount)
	values := make([]*num.Int, witnessCount)
	blindings := make([]*intcom.Witness, witnessCount)
	for i := range witnessCount {
		zeroBlinding, err := p.sampleBlinding(p.blindingRange)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample commitment randomness %d", i)
		}
		witnessCommitments[i], err = p.commit(num.Z().Zero(), zeroBlinding)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot commit to zero %d", i)
		}
		values[i], err = num.Z().Random(num.Z().Zero(), p.maskRanges[i], p.prng)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample response %d", i)
		}
		blindings[i], err = p.sampleBlinding(p.blindingMaskRange)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample response randomness %d", i)
		}
		opened, err := p.commit(values[i], blindings[i])
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot commit to response %d", i)
		}
		scaled, err := p.key.CommitmentScalarOp(witnessCommitments[i], e)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot scale witness commitment %d", i)
		}
		inverse, err := p.key.CommitmentOpInv(scaled)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot invert witness commitment %d", i)
		}
		maskCommitments[i], err = p.key.CommitmentOp(opened, inverse)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot form mask commitment %d", i)
		}
	}

	nonce, err := statement.publicKey.SampleNonce(p.prng)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample the response nonce")
	}
	encrypted, err := encryptCombination(statement.publicKey, statement.scaledKeyCiphertext, statement.message, statement.r, p.order, values, nonce)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot encrypt the responses")
	}
	negated, err := statement.publicKey.CiphertextScalarOp(statement.ciphertext, e.Neg())
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot compute c^{-e}")
	}
	ciphertextMask, err := statement.publicKey.CiphertextOp(encrypted, negated)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot form the mask ciphertext")
	}
	generatorMask := statement.noncePoint.ScalarOp(p.scalar(values[0])).Op(p.generator.ScalarOp(eScalar).OpInv())
	shareMask := statement.noncePoint.ScalarOp(p.scalar(values[1])).Op(statement.sharePoint.ScalarOp(eScalar).OpInv())

	commitment, err := NewCommitment(witnessCommitments, maskCommitments, generatorMask, shareMask, ciphertextMask)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create commitment")
	}
	response, err := NewResponse(values, blindings, nonce)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create response")
	}
	return commitment, response, nil
}

// ValidateStatement checks, for an honest prover, that the witness is a YES
// instance: ρ < MaskBound, w4 is a unit modulo N, w1·R2 = G, w2·R2 = Q2 and
// c = Enc_N(w1·m' + w2·r + w3·q; w4) ⊕ (w1 ⊙ c'_key). It also checks the
// public condition on N.
func (p *Protocol[E, S]) ValidateStatement(statement *Statement[E, S], witness *Witness[S]) error {
	if statement == nil || witness == nil {
		return ErrInvalidArgument.WithMessage("statement and witness must not be nil")
	}
	if err := p.ValidatePublicKey(statement.publicKey); err != nil {
		return errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	if !witness.mask.Lift().Compare(p.maskBound).IsLessThan() {
		return ErrValidationFailed.WithMessage("mask does not lie in [0, MaskBound)")
	}
	if !statement.publicKey.NonceGroup().Contains(witness.nonce.Value()) {
		return ErrValidationFailed.WithMessage("nonce is not a unit modulo N")
	}
	if !statement.noncePoint.ScalarOp(witness.inverseNonce).Equal(p.generator) {
		return ErrValidationFailed.WithMessage("w1 is not the inverse of the nonce share")
	}
	if !statement.noncePoint.ScalarOp(witness.shareTerm).Equal(statement.sharePoint) {
		return ErrValidationFailed.WithMessage("w2 is not the inverse nonce share times the key share")
	}
	expected, err := EncryptPartialSignature(statement.publicKey, statement.scaledKeyCiphertext, statement.message, statement.r, witness)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not recompute the partial signature")
	}
	if !expected.Equal(statement.ciphertext) {
		return ErrValidationFailed.WithMessage("witness does not open the partial-signature ciphertext")
	}
	return nil
}

// parseChallenge reads the challenge as a non-negative κc-bit integer and
// returns it both as an integer and as a scalar.
func (p *Protocol[E, S]) parseChallenge(challenge sigma.ChallengeBytes) (*num.Int, S, error) {
	var nilS S
	if len(challenge) != ChallengeBytesLength {
		return nil, nilS, ErrInvalidArgument.WithMessage("challenge must have %d bytes", ChallengeBytesLength)
	}
	integer, err := num.N().FromBytesBE(challenge)
	if err != nil {
		return nil, nilS, errs.Wrap(err).WithMessage("could not parse challenge")
	}
	e := integer.Lift()
	return e, p.scalar(e), nil
}

// scalar reduces an integer into the scalar field.
func (p *Protocol[E, S]) scalar(value *num.Int) S {
	if value.IsZero() {
		return p.field.Zero()
	}
	out, err := p.field.FromBytesBEReduce(value.Abs().BytesBE())
	if err != nil {
		panic(fmt.Sprintf("paillierecdsa: cannot reduce integer into the scalar field: %v", err))
	}
	if value.IsNegative() {
		return out.Neg()
	}
	return out
}

// commit computes g^value·h^blinding modulo N_ped.
func (p *Protocol[E, S]) commit(value *num.Int, blinding *intcom.Witness) (*intcom.Commitment, error) {
	message, err := intcom.NewMessage(value)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid commitment message")
	}
	out, err := p.key.CommitWithWitness(message, blinding)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot commit")
	}
	return out, nil
}

// sampleBlinding draws commitment randomness uniformly from [0, bound).
func (p *Protocol[E, S]) sampleBlinding(bound *num.Int) (*intcom.Witness, error) {
	value, err := num.Z().Random(num.Z().Zero(), bound, p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample randomness")
	}
	out, err := intcom.NewWitness(value)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid randomness")
	}
	return out, nil
}

// validateElements checks that every ciphertext, nonce, commitment and
// point of a transcript belongs to the expected structure.
func (p *Protocol[E, S]) validateElements(statement *Statement[E, S], commitment *Commitment[E, S], response *Response) error {
	publicKey := statement.publicKey
	for name, ciphertext := range map[string]*paillier.Ciphertext{"c'_key": statement.scaledKeyCiphertext, "c": statement.ciphertext, "c'_enc": commitment.ciphertextMask} {
		if !publicKey.CiphertextGroup().Contains(ciphertext.Value()) {
			return ErrValidationFailed.WithMessage("%s is not a unit modulo N²", name)
		}
	}
	if !publicKey.NonceGroup().Contains(response.nonce.Value()) {
		return ErrValidationFailed.WithMessage("r''_enc is not a unit modulo N")
	}
	for i := range witnessCount {
		if !p.key.CommitmentGroup().Contains(commitment.witnessCommitments[i].Value()) || !p.key.CommitmentGroup().Contains(commitment.maskCommitments[i].Value()) {
			return ErrValidationFailed.WithMessage("integer commitments %d are not units modulo N_ped", i)
		}
	}
	for name, point := range map[string]E{"Q2": statement.sharePoint, "R2": statement.noncePoint, "G'": commitment.generatorMask, "Q'_2": commitment.shareMask} {
		if point.Structure().Name() != p.group.Name() {
			return ErrValidationFailed.WithMessage("%s belongs to a different group", name)
		}
	}
	return nil
}
