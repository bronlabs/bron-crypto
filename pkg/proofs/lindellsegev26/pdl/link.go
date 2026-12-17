package pdl

import (
	"fmt"
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
)

// link is the three-move Schnorr-like sub-protocol of ΠPDL that ties the
// Paillier plaintext of c_key to the discrete logarithm of Q1. The prover
// sends c_r = Enc_N(r; r_rand) and R = r·G, receives e, and answers with
// z = e·x1 + r over the integers and r_z = r_rand·r_key^e. The verifier
// checks z ≤ q·2^(τ·m+κs), z·G = R + e·Q1 and
// Enc_N(z; r_z) = c_r ⊕ (e ⊙ c_key).
//
// It is deliberately not exported as a sigma.Protocol. Two accepting
// transcripts give (e − e')·x1 ≡ z − z' modulo q on the curve and modulo N
// inside the encryption, and the two residues agree only once the plaintext
// of c_key is known to be below 2^(τ·m), so that the Paillier congruence
// lifts to the integers (Claim C.8). That bound is supplied by the Paillier
// range argument, which Prover and Verifier run after the link. On its own
// the link accepts, for example, c_key encrypting 2^(-1) mod N together with
// Q1 = (2^(-1) mod q)·G on every even challenge.
type link[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	group     algebra.PrimeGroup[E, S]
	field     algebra.PrimeField[S]
	generator E

	// length is τ·m, the bit length of the proven range, and rangeBound is
	// 2^length.
	length     int
	rangeBound *num.Nat
	// challengeBytesLength is the byte length of a challenge: challenges are
	// non-negative integers below 2^(8·challengeBytesLength) < q.
	challengeBytesLength int
	// responseBound is q·2^(τ·m+κs): masks are sampled below it and the
	// response must not exceed it.
	responseBound *num.Nat
	// modulusBound is q·2^(τ·m+κs+1), which N must exceed so that response
	// differences never wrap modulo N.
	modulusBound *num.Nat

	prng io.Reader
}

// linkState is the prover's secret state between its two moves: the integer
// mask r and the Paillier nonce r_rand. It is secret material.
type linkState struct {
	mask  *num.Nat
	nonce *paillier.Nonce
}

// newLink instantiates the link for the given parameters. prng must be
// cryptographically secure; it supplies the prover's masks. The challenge
// has ⌊(⌈log2 q⌉ − 1)/8⌋ bytes, which is at least κc bits because
// paillierrange.NewParameters requires q > 2^(2κc − 1).
func newLink[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], prng io.Reader) (*link[E, S], error) {
	order, err := num.N().FromCardinal(params.field.Order())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not read the field order")
	}
	responseBound := order.Lsh(uint(params.Length() + base.StatisticalSecurityBits))
	return &link[E, S]{
		group:                params.group,
		field:                params.field,
		generator:            params.group.Generator(),
		length:               params.Length(),
		rangeBound:           num.N().One().Lsh(uint(params.Length())),
		challengeBytesLength: (params.field.BitLen() - 1) / 8,
		responseBound:        responseBound,
		modulusBound:         responseBound.Lsh(1),
		prng:                 prng,
	}, nil
}

// commit samples r ← [0, q·2^(τ·m+κs)) and r_rand ← Z_N^* and forms the
// first message c_r = Enc_N(r; r_rand), R = r·G.
func (l *link[E, S]) commit(statement *Statement[E, S]) (*Round1Message[E, S], *linkState, error) {
	mask, err := num.N().Random(num.N().Zero(), l.responseBound, l.prng)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample mask")
	}
	nonce, err := statement.publicKey.SampleNonce(l.prng)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample nonce")
	}
	ciphertext, err := encrypt(statement.publicKey, mask, nonce)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot encrypt mask")
	}
	message, err := NewRound1Message(ciphertext, l.generator.ScalarOp(l.scalar(mask)))
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create round 1 message")
	}
	return message, &linkState{mask: mask, nonce: nonce}, nil
}

// respond computes z = e·x1 + r over the integers and r_z = r_rand·r_key^e
// modulo N.
func (l *link[E, S]) respond(statement *Statement[E, S], witness *Witness, state *linkState, challenge []byte) (*Response, error) {
	e, _, err := l.parseChallenge(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	integer := witness.value.Mul(e).Add(state.mask)
	scaled, err := statement.publicKey.NonceScalarOp(witness.nonce, e.Lift())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot raise the witness nonce")
	}
	nonce, err := statement.publicKey.NonceOp(state.nonce, scaled)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot combine nonces")
	}
	response, err := NewResponse(integer, nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create response")
	}
	return response, nil
}

// verify checks the public condition on N, that c_key and c_r are units
// modulo N² and r_z a unit modulo N, that 0 ≤ z ≤ q·2^(τ·m+κs), and the two
// equations z·G = R + e·Q1 and Enc_N(z; r_z) = c_r ⊕ (e ⊙ c_key).
func (l *link[E, S]) verify(statement *Statement[E, S], first *Round1Message[E, S], challenge []byte, response *Response) error {
	if first == nil || response == nil {
		return ErrInvalidArgument.WithMessage("round 1 message and response must not be nil")
	}
	e, eScalar, err := l.parseChallenge(challenge)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge")
	}
	if err := l.validatePublicKey(statement.publicKey); err != nil {
		return errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	if err := l.validateElements(statement, first, response); err != nil {
		return errs.Wrap(err).WithMessage("invalid transcript elements")
	}
	publicKey := statement.publicKey
	if !response.integer.IsLessThanOrEqual(l.responseBound) {
		return ErrVerificationFailed.WithMessage("response exceeds the bound")
	}

	lhs := l.generator.ScalarOp(l.scalar(response.integer))
	rhs := first.point.Op(statement.point.ScalarOp(eScalar))
	if !lhs.Equal(rhs) {
		return ErrVerificationFailed.WithMessage("curve equation does not hold")
	}

	encrypted, err := encrypt(publicKey, response.integer, response.nonce)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot re-encrypt the response")
	}
	scaled, err := publicKey.CiphertextScalarOp(statement.ciphertext, e.Lift())
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot scale the ciphertext")
	}
	expected, err := publicKey.CiphertextOp(first.ciphertext, scaled)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot combine ciphertexts")
	}
	if !encrypted.Equal(expected) {
		return ErrVerificationFailed.WithMessage("Paillier equation does not hold")
	}
	return nil
}

// validateStatement checks, for an honest prover, that the witness opens
// the statement: x1 lies in [0, 2^(τ·m)), c_key = Enc_N(x1; r_key) and
// Q1 = x1·G. It also checks the public condition on N.
func (l *link[E, S]) validateStatement(statement *Statement[E, S], witness *Witness) error {
	if err := l.validatePublicKey(statement.publicKey); err != nil {
		return errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	// A constant-time comparison: TrueLen would leak the leading zero bits of
	// the witness.
	if !witness.value.Compare(l.rangeBound).IsLessThan() {
		return ErrValidationFailed.WithMessage("value does not lie in [0, 2^%d)", l.length)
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
	if !l.generator.ScalarOp(l.scalar(witness.value)).Equal(statement.point) {
		return ErrValidationFailed.WithMessage("witness is not the discrete logarithm of the point")
	}
	return nil
}

// validatePublicKey checks the verifier-side condition on the modulus:
// N > q·2^(τ·m+κs+1), so that response differences never wrap modulo N.
// The conditions of the Paillier range argument (no small prime factors,
// gcd(N, φ(N)) = 1) are checked there and by the key owner's proof.
func (l *link[E, S]) validatePublicKey(publicKey *paillier.PublicKey) error {
	if !l.modulusBound.Compare(publicKey.Group().N().Nat()).IsLessThan() {
		return ErrValidationFailed.WithMessage("Paillier modulus must exceed q·2^%d", l.length+base.StatisticalSecurityBits+1)
	}
	return nil
}

// parseChallenge reads the challenge as a non-negative integer below q and
// returns it both as an integer and as a scalar.
func (l *link[E, S]) parseChallenge(challenge []byte) (*num.Nat, S, error) {
	var nilS S
	if len(challenge) != l.challengeBytesLength {
		return nil, nilS, ErrInvalidArgument.WithMessage("challenge must have %d bytes", l.challengeBytesLength)
	}
	integer, err := num.N().FromBytesBE(challenge)
	if err != nil {
		return nil, nilS, errs.Wrap(err).WithMessage("could not parse challenge")
	}
	return integer, l.scalar(integer), nil
}

// scalar reduces an integer into the scalar field.
func (l *link[E, S]) scalar(value *num.Nat) S {
	if value.IsZero() {
		return l.field.Zero()
	}
	out, err := l.field.FromBytesBEReduce(value.BytesBE())
	if err != nil {
		panic(fmt.Sprintf("pdl: cannot reduce integer into the scalar field: %v", err))
	}
	return out
}

// validateElements checks that every ciphertext, nonce and point of a
// transcript belongs to the expected structure.
func (l *link[E, S]) validateElements(statement *Statement[E, S], first *Round1Message[E, S], response *Response) error {
	publicKey := statement.publicKey
	if !publicKey.CiphertextGroup().Contains(statement.ciphertext.Value()) {
		return ErrValidationFailed.WithMessage("c_key is not a unit modulo N²")
	}
	if !publicKey.CiphertextGroup().Contains(first.ciphertext.Value()) {
		return ErrValidationFailed.WithMessage("c_r is not a unit modulo N²")
	}
	if !publicKey.NonceGroup().Contains(response.nonce.Value()) {
		return ErrValidationFailed.WithMessage("r_z is not a unit modulo N")
	}
	if statement.point.Structure().Name() != l.group.Name() || first.point.Structure().Name() != l.group.Name() {
		return ErrValidationFailed.WithMessage("points belong to a different group")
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
