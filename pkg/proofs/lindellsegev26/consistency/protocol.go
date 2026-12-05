package consistency

import (
	"encoding/binary"
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/nt"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/numct"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
)

// ComputeProverCommitment generates the prover's first message: for every
// repetition, Pedersen commitments to fresh integer masks together with a
// Paillier encryption of their combination.
func (p *Protocol[E, S]) ComputeProverCommitment(statement *Statement[E, S], witness *Witness[S]) (*Commitment[E, S], *State[S], error) {
	if err := p.ValidateStatement(statement, witness); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid statement or witness")
	}
	tau := p.digitBits
	m := p.count
	publicKey := statement.publicKey

	masks := make([][]*num.Nat, Repetitions)
	maskBlinds := make([][]S, Repetitions)
	maskCommitments := make([][]*pedersencom.Commitment[E, S], Repetitions)
	nonces := make([]*paillier.Nonce, Repetitions)
	ciphertexts := make([]*paillier.Ciphertext, Repetitions)
	for i := range Repetitions {
		masks[i] = make([]*num.Nat, m)
		maskBlinds[i] = make([]S, m)
		maskCommitments[i] = make([]*pedersencom.Commitment[E, S], m)
		combined := num.N().Zero()
		for j := range m {
			var err error
			if masks[i][j], err = num.N().Random(num.N().Zero(), p.maskBound, p.prng); err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot sample mask (%d, %d)", i, j)
			}
			if maskBlinds[i][j], err = p.field.Random(p.prng); err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot sample mask blinding (%d, %d)", i, j)
			}
			if maskCommitments[i][j], err = p.commit(p.scalar(masks[i][j]), maskBlinds[i][j]); err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot commit to mask (%d, %d)", i, j)
			}
			combined = combined.Add(masks[i][j].Lsh(uint(tau * j)))
		}
		var err error
		if nonces[i], err = publicKey.SampleNonce(p.prng); err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample nonce %d", i)
		}
		if ciphertexts[i], err = encrypt(publicKey, combined, nonces[i]); err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot encrypt the masks of repetition %d", i)
		}
	}

	commitment, err := NewCommitment(ciphertexts, maskCommitments)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create commitment")
	}
	state, err := NewState(masks, maskBlinds, nonces)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create state")
	}
	return commitment, state, nil
}

// ComputeProverResponse computes d_{i,j} = e_i·x_j + r_{i,j} over the
// integers, η_{i,j} = e_i·ρ_j + μ_{i,j} in the scalar field and
// D_i = ω^{e_i}·ω_i modulo N.
func (p *Protocol[E, S]) ComputeProverResponse(statement *Statement[E, S], witness *Witness[S], commitment *Commitment[E, S], state *State[S], challenge sigma.ChallengeBytes) (*Response[S], error) {
	if err := p.ValidateStatement(statement, witness); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid statement or witness")
	}
	if commitment == nil || state == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment and state must not be nil")
	}
	m := p.count
	if len(state.masks[0]) != m {
		return nil, ErrInvalidArgument.WithMessage("state must carry %d digits", m)
	}
	es, err := splitChallenge(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	digits, err := p.digitIntegers(witness.value)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot decompose the witness")
	}

	integers := make([][]*num.Nat, Repetitions)
	scalars := make([][]S, Repetitions)
	nonces := make([]*paillier.Nonce, Repetitions)
	for i, e := range es {
		eNat := num.N().FromUint64(uint64(e))
		eScalar := p.field.FromUint64(uint64(e))
		integers[i] = make([]*num.Nat, m)
		scalars[i] = make([]S, m)
		for j := range m {
			integers[i][j] = digits[j].Mul(eNat).Add(state.masks[i][j])
			scalars[i][j] = witness.blindings[j].Mul(eScalar).Add(state.maskBlinds[i][j])
		}
		scaled, err := statement.publicKey.NonceScalarOp(witness.nonce, num.Z().FromUint64(uint64(e)))
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot raise the witness nonce for repetition %d", i)
		}
		if nonces[i], err = statement.publicKey.NonceOp(scaled, state.nonces[i]); err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot combine nonces for repetition %d", i)
		}
	}
	response, err := NewResponse(integers, scalars, nonces)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create response")
	}
	return response, nil
}

// Verify checks the public conditions on N, that every response integer is
// bounded, that every repetition satisfies the Paillier equation
// c^{e_i}·c_i = Enc_N(Σ_j d_{i,j}·2^(τ·j); D_i), and that the t·m Pedersen
// equations e_i·P_j + P̄_{i,j} = g^{d_{i,j}} h^{η_{i,j}} hold. The Pedersen
// equations are checked as one multi-scalar multiplication of a random
// linear combination whose coefficients are sampled from the protocol's
// prng on every call (Appendix C.2, step 5(e)ii).
func (p *Protocol[E, S]) Verify(statement *Statement[E, S], commitment *Commitment[E, S], challenge sigma.ChallengeBytes, response *Response[S]) error {
	if statement == nil || commitment == nil || response == nil {
		return ErrInvalidArgument.WithMessage("statement, commitment and response must not be nil")
	}
	es, err := splitChallenge(challenge)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge")
	}
	if err := p.ValidatePublicKey(statement.publicKey); err != nil {
		return errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	m := p.count
	if len(statement.digits) != m || len(commitment.masks[0]) != m || len(response.integers[0]) != m {
		return ErrVerificationFailed.WithMessage("statement, commitment and response must carry %d digits", m)
	}
	if err := p.validateElements(statement, commitment, response); err != nil {
		return errs.Wrap(err).WithMessage("invalid transcript elements")
	}

	tau := p.digitBits
	publicKey := statement.publicKey

	// Random linear combination of the Pedersen equations: the coefficient of
	// P_j is Σ_i λ_{i,j} e_i, of P̄_{i,j} is λ_{i,j}, of g is −Σ λ_{i,j} d_{i,j}
	// and of h is −Σ λ_{i,j} η_{i,j}; the sum must be the identity.
	digitCoefficients := make([]S, m)
	for j := range m {
		digitCoefficients[j] = p.field.Zero()
	}
	gCoefficient := p.field.Zero()
	hCoefficient := p.field.Zero()
	scalars := make([]S, 0, m+Repetitions*m+2)
	points := make([]E, 0, m+Repetitions*m+2)

	for i, e := range es {
		eScalar := p.field.FromUint64(uint64(e))
		combined := num.N().Zero()
		for j := range m {
			d := response.integers[i][j]
			if !d.IsLessThanOrEqual(p.maskBound) {
				return ErrVerificationFailed.WithMessage("response integer (%d, %d) exceeds the mask bound", i, j)
			}
			combined = combined.Add(d.Lsh(uint(tau * j)))

			lambda, err := p.field.Random(p.prng)
			if err != nil {
				return errs.Wrap(err).WithMessage("cannot sample batching coefficient (%d, %d)", i, j)
			}
			digitCoefficients[j] = digitCoefficients[j].Add(lambda.Mul(eScalar))
			gCoefficient = gCoefficient.Sub(lambda.Mul(p.scalar(d)))
			hCoefficient = hCoefficient.Sub(lambda.Mul(response.scalars[i][j]))
			scalars = append(scalars, lambda)
			points = append(points, commitment.masks[i][j].Value())
		}

		rhs, err := encrypt(publicKey, combined, response.nonces[i])
		if err != nil {
			return errs.Wrap(err).WithMessage("response integers of repetition %d do not form a plaintext", i)
		}
		scaled, err := publicKey.CiphertextScalarOp(statement.ciphertext, num.Z().FromUint64(uint64(e)))
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot scale the ciphertext for repetition %d", i)
		}
		lhs, err := publicKey.CiphertextOp(scaled, commitment.ciphertexts[i])
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot combine ciphertexts for repetition %d", i)
		}
		if !lhs.Equal(rhs) {
			return ErrVerificationFailed.WithMessage("Paillier equation does not hold at repetition %d", i)
		}
	}

	for j := range m {
		scalars = append(scalars, digitCoefficients[j])
		points = append(points, statement.digits[j].Value())
	}
	scalars = append(scalars, gCoefficient, hCoefficient)
	points = append(points, p.key.G(), p.key.H())
	if !algebrautils.MultiScalarMul(scalars, points).IsOpIdentity() {
		return ErrVerificationFailed.WithMessage("batched Pedersen equations do not hold")
	}
	return nil
}

// RunSimulator produces an accepting transcript for the challenge without
// the witness: it samples the response uniformly (d_{i,j} below the mask
// bound, η_{i,j} in the field, D_i a unit) and solves the verification
// equations for the commitment, P̄_{i,j} = g^{d_{i,j}} h^{η_{i,j}} · P_j^{−e_i}
// and c_i = Enc_N(Σ_j d_{i,j}·2^(τ·j); D_i) · c^{−e_i}.
func (p *Protocol[E, S]) RunSimulator(statement *Statement[E, S], challenge sigma.ChallengeBytes) (*Commitment[E, S], *Response[S], error) {
	if statement == nil {
		return nil, nil, ErrInvalidArgument.WithMessage("statement must not be nil")
	}
	es, err := splitChallenge(challenge)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	m := p.count
	if len(statement.digits) != m {
		return nil, nil, ErrInvalidArgument.WithMessage("statement must carry %d digits", m)
	}
	tau := p.digitBits
	publicKey := statement.publicKey

	integers := make([][]*num.Nat, Repetitions)
	scalars := make([][]S, Repetitions)
	nonces := make([]*paillier.Nonce, Repetitions)
	maskCommitments := make([][]*pedersencom.Commitment[E, S], Repetitions)
	ciphertexts := make([]*paillier.Ciphertext, Repetitions)
	for i, e := range es {
		eScalar := p.field.FromUint64(uint64(e))
		integers[i] = make([]*num.Nat, m)
		scalars[i] = make([]S, m)
		maskCommitments[i] = make([]*pedersencom.Commitment[E, S], m)
		combined := num.N().Zero()
		for j := range m {
			var err error
			if integers[i][j], err = num.N().Random(num.N().Zero(), p.maskBound, p.prng); err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot sample response integer (%d, %d)", i, j)
			}
			if scalars[i][j], err = p.field.Random(p.prng); err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot sample response scalar (%d, %d)", i, j)
			}
			opening, err := p.commit(p.scalar(integers[i][j]), scalars[i][j])
			if err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot commit to response (%d, %d)", i, j)
			}
			scaledDigit, err := p.key.CommitmentScalarOp(statement.digits[j], eScalar)
			if err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot scale digit commitment %d", j)
			}
			negated, err := p.key.CommitmentOpInv(scaledDigit)
			if err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot negate digit commitment %d", j)
			}
			if maskCommitments[i][j], err = p.key.CommitmentOp(opening, negated); err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot form mask commitment (%d, %d)", i, j)
			}
			combined = combined.Add(integers[i][j].Lsh(uint(tau * j)))
		}
		var err error
		if nonces[i], err = publicKey.SampleNonce(p.prng); err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot sample response nonce %d", i)
		}
		encrypted, err := encrypt(publicKey, combined, nonces[i])
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot encrypt the response of repetition %d", i)
		}
		negated, err := publicKey.CiphertextScalarOp(statement.ciphertext, num.Z().FromUint64(uint64(e)).Neg())
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot compute c^{-e} for repetition %d", i)
		}
		if ciphertexts[i], err = publicKey.CiphertextOp(encrypted, negated); err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot form ciphertext %d", i)
		}
	}

	commitment, err := NewCommitment(ciphertexts, maskCommitments)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create commitment")
	}
	response, err := NewResponse(integers, scalars, nonces)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create response")
	}
	return commitment, response, nil
}

// ValidateStatement checks, for an honest prover, that the witness opens the
// statement: the value lies in [0, 2^(τ·m)), c = Enc_N(x; ω) and every
// P_j = g^{x_j} h^{ρ_j}. It also checks the public conditions on N.
func (p *Protocol[E, S]) ValidateStatement(statement *Statement[E, S], witness *Witness[S]) error {
	if statement == nil || witness == nil {
		return ErrInvalidArgument.WithMessage("statement and witness must not be nil")
	}
	if err := p.ValidatePublicKey(statement.publicKey); err != nil {
		return errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	m := p.count
	if len(statement.digits) != m || len(witness.blindings) != m {
		return ErrValidationFailed.WithMessage("statement and witness must carry %d digits", m)
	}
	digits, err := p.Digits(witness.value)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid value")
	}
	publicKey := statement.publicKey
	if !publicKey.NonceGroup().Contains(witness.nonce.Value()) {
		return ErrValidationFailed.WithMessage("nonce is not a unit modulo N")
	}
	expected, err := encrypt(publicKey, witness.value, witness.nonce)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not re-encrypt the value")
	}
	if !expected.Equal(statement.ciphertext) {
		return ErrValidationFailed.WithMessage("witness does not open the ciphertext")
	}
	for j := range m {
		commitment, err := p.commit(digits[j], witness.blindings[j])
		if err != nil {
			return errs.Wrap(err).WithMessage("could not recompute digit commitment %d", j)
		}
		if !commitment.Equal(statement.digits[j]) {
			return ErrValidationFailed.WithMessage("witness does not open digit commitment %d", j)
		}
	}
	return nil
}

// ValidatePublicKey checks the verifier-side conditions on the modulus: it
// has at least MinModulusBits bits, so that every plaintext of the protocol
// stays below N, and no prime factor below 2^ℓ, so that challenge
// differences are invertible modulo N. That gcd(N, φ(N)) = 1 is assumed to
// have been proven by the key owner.
func (p *Protocol[E, S]) ValidatePublicKey(publicKey *paillier.PublicKey) error {
	if publicKey == nil {
		return ErrInvalidArgument.WithMessage("public key must not be nil")
	}
	modulus := publicKey.Group().N()
	if modulus.TrueLen() < p.minModulusBits {
		return ErrValidationFailed.WithMessage("Paillier modulus must have at least %d bits", p.minModulusBits)
	}
	if nt.HasPrimeFactorBelow(modulus, 1<<ChallengeBits) {
		return ErrValidationFailed.WithMessage("Paillier modulus has a prime factor below 2^%d", ChallengeBits)
	}
	return nil
}

// Digits returns the base-2^τ digits of value as scalars, or an error if the
// value does not lie in [0, 2^(τ·m)). The range check is a constant-time
// comparison and the decomposition is constant time in value; see
// digitIntegers.
func (p *Protocol[E, S]) Digits(value *num.Nat) ([]S, error) {
	if value == nil {
		return nil, ErrInvalidArgument.WithMessage("value must not be nil")
	}
	if !value.Compare(p.rangeBound).IsLessThan() {
		return nil, ErrValidationFailed.WithMessage("value does not lie in [0, 2^%d)", p.Length())
	}
	integers, err := p.digitIntegers(value)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot decompose the value")
	}
	scalars := make([]S, p.count)
	for j, integer := range integers {
		scalars[j] = p.scalar(integer)
	}
	return scalars, nil
}

// digitIntegers returns the base-2^τ digits of value as integers, each with
// an announced length of τ bits. Digit j is value >> (τ·j) truncated to τ
// bits by a constant-time shift, so neither the running time nor the memory
// access pattern depends on the bits of value, which is the prover's witness.
func (p *Protocol[E, S]) digitIntegers(value *num.Nat) ([]*num.Nat, error) {
	tau := uint(p.digitBits)
	integers := make([]*num.Nat, p.count)
	for j := range p.count {
		var digit numct.Nat
		digit.RshCap(value.Value(), tau*uint(j), p.digitBits)
		integer, err := num.N().FromNatCT(&digit)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot form digit %d", j)
		}
		integers[j] = integer
	}
	return integers, nil
}

// scalar reduces an integer into the scalar field. Every integer handled by
// the protocol is below q, so the reduction is the identity.
func (p *Protocol[E, S]) scalar(value *num.Nat) S {
	if value.IsZero() {
		return p.field.Zero()
	}
	out, err := p.field.FromBytesBEReduce(value.BytesBE())
	if err != nil {
		panic(fmt.Sprintf("consistency: cannot reduce integer into the scalar field: %v", err))
	}
	return out
}

// commit computes the Pedersen commitment g^{message} h^{blinding}.
func (p *Protocol[E, S]) commit(message, blinding S) (*pedersencom.Commitment[E, S], error) {
	msg, err := pedersencom.NewMessage(message)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form message")
	}
	wit, err := pedersencom.NewWitness(blinding)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form witness")
	}
	out, err := p.key.CommitWithWitness(msg, wit)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot commit")
	}
	return out, nil
}

// validateElements checks that every group element, scalar, ciphertext and
// nonce of a transcript belongs to the expected structure.
func (p *Protocol[E, S]) validateElements(statement *Statement[E, S], commitment *Commitment[E, S], response *Response[S]) error {
	publicKey := statement.publicKey
	if !publicKey.CiphertextGroup().Contains(statement.ciphertext.Value()) {
		return ErrValidationFailed.WithMessage("ciphertext is not a unit modulo N²")
	}
	for j, digit := range statement.digits {
		if digit.Value().Structure().Name() != p.group.Name() {
			return ErrValidationFailed.WithMessage("digit commitment %d belongs to a different group", j)
		}
	}
	for i := range Repetitions {
		if !publicKey.CiphertextGroup().Contains(commitment.ciphertexts[i].Value()) {
			return ErrValidationFailed.WithMessage("ciphertext %d is not a unit modulo N²", i)
		}
		if !publicKey.NonceGroup().Contains(response.nonces[i].Value()) {
			return ErrValidationFailed.WithMessage("response nonce %d is not a unit modulo N", i)
		}
		for j, mask := range commitment.masks[i] {
			if mask.Value().Structure().Name() != p.group.Name() {
				return ErrValidationFailed.WithMessage("mask commitment (%d, %d) belongs to a different group", i, j)
			}
			if utils.IsNil(response.scalars[i][j]) || response.scalars[i][j].Structure().Name() != p.field.Name() {
				return ErrValidationFailed.WithMessage("response scalar (%d, %d) belongs to a different field", i, j)
			}
		}
	}
	return nil
}

// encrypt encrypts a non-negative integer below N under the public key with
// the given nonce.
func encrypt(publicKey *paillier.PublicKey, value *num.Nat, nonce *paillier.Nonce) (*paillier.Ciphertext, error) {
	plaintext, err := paillier.NewPlaintextFromNat(value, publicKey.PlaintextGroup().Modulus())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("value is not a valid plaintext")
	}
	out, err := publicKey.EncryptWithNonce(plaintext, nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot encrypt")
	}
	return out, nil
}

// splitChallenge parses each repetition's challenge as a big-endian uint16,
// so ChallengeBits must stay 16. Both conversions below fail to compile
// otherwise, since a negative constant does not convert to uint.
const (
	_ = uint(ChallengeBits - 16)
	_ = uint(16 - ChallengeBits)
)

// splitChallenge splits the challenge bytes into t challenges of ℓ bits each.
func splitChallenge(challenge sigma.ChallengeBytes) ([Repetitions]uint16, error) {
	var out [Repetitions]uint16
	if len(challenge) != ChallengeBytesLength {
		return out, ErrInvalidArgument.WithMessage("challenge must have %d bytes", ChallengeBytesLength)
	}
	for i := range Repetitions {
		out[i] = binary.BigEndian.Uint16(challenge[2*i : 2*i+2])
	}
	return out, nil
}
