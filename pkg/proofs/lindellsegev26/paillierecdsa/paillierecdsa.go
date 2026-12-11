package paillierecdsa

import (
	"fmt"
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
)

const (
	// Name identifies the protocol.
	Name = "LINDELL_SEGEV26_PAILLIER_ECDSA"
	// ChallengeBytesLength is the byte length of a challenge: challenges are
	// uniformly random κc-bit integers.
	ChallengeBytesLength = base.ComputationalSecurityBytesCeil
	// witnessCount is the number of committed witnesses w1, w2, w3.
	witnessCount = 3
	// specialSoundness: two accepting transcripts with distinct challenges
	// yield a witness of the promise relation.
	specialSoundness = 2
)

// Protocol is the Σ-protocol ΠPaillierECDSA for a prime-order group with
// generator G, scalar field of order q, and ring-Pedersen integer commitment
// parameters (N_ped, g, h) = (N̂, s, t) of an intcom key. The verifier owns
// those parameters and has proven g ∈ ⟨h⟩ to the prover (package prm); the
// prover must have verified that proof before committing, since hiding
// depends on it.
//
// The protocol is parameterised by keyBound, an exclusive upper bound K on
// the plaintext of the scaled key ciphertext c'_key of the statement. In the
// paper c'_key = r ⊙ c_key encrypts r·x1 < q·2^(τ·m); with an MSP-shared key
// it is a public combination of the primary's component ciphertexts and K
// grows with the number of components. The masking range of ρ, the bounds
// on w3 and the lower bound on N all scale with K, see README.md.
type Protocol[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	name      sigma.Name
	group     algebra.PrimeGroup[E, S]
	field     algebra.PrimeField[S]
	generator E
	key       *intcom.CommitmentKey
	prng      io.Reader

	// order is q and keyBound is K.
	order    *num.Int
	keyBound *num.Int
	// maskBound is (K + 2q)·2^κs, the honest range of w3 = ρ: it exceeds the
	// integer carry of the plaintext of c by the factor 2^κs that the
	// simulation needs.
	maskBound *num.Int
	// maskRanges are the ranges of the prover's masks w'_i:
	// q·2^(κs+κc) for i = 1, 2 and maskBound·2^(κs+κc) for i = 3.
	maskRanges []*num.Int
	// responseBounds are the exclusive upper bounds the verifier imposes on
	// the responses w”_i: q·2^(κs+κc+1) for i = 1, 2 and
	// maskBound·2^(κs+κc+1) for i = 3.
	responseBounds []*num.Int
	// blindingRange is N_ped·2^κs, the range of the commitment randomness
	// r_{W_i}; blindingMaskRange is N_ped·2^(2κs+κc), the range of the mask
	// randomness r'_{W_i}.
	blindingRange     *num.Int
	blindingMaskRange *num.Int
	// blindingBound is N_ped·2^(2κs+κc+1), the exclusive upper bound the
	// verifier imposes on the response randomness r”_{W_i} = e·r_{W_i} +
	// r'_{W_i}, which an honest prover never reaches. The paper leaves
	// r”_{W_i} unbounded; the bound keeps the verifier's exponentiations
	// at honest sizes whatever a prover sends.
	blindingBound *num.Int
	// modulusBound is 2·(2q·B12 + q·B3 + K·B12) for the response bounds B12
	// and B3, which the Paillier modulus must exceed so that every plaintext
	// allowed by the promise relation has absolute value below N/2 and
	// centred decoding is exact. For K = q² it is below the paper's
	// q³·2^(2κs+κc+3).
	modulusBound *num.Int
}

// NewProtocol constructs the protocol. group and field are the curve and
// its scalar field, key the verifier's integer commitment parameters,
// keyBound the exclusive upper bound on the plaintext of c'_key, and prng a
// cryptographically secure source for the prover's masks and the simulator.
func NewProtocol[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](group algebra.PrimeGroup[E, S], field algebra.PrimeField[S], key *intcom.CommitmentKey, keyBound *num.Int, prng io.Reader) (*Protocol[E, S], error) {
	if utils.IsNil(group) || utils.IsNil(field) {
		return nil, ErrInvalidArgument.WithMessage("group and field must not be nil")
	}
	if key == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment key must not be nil")
	}
	if keyBound == nil || !keyBound.IsPositive() {
		return nil, ErrInvalidArgument.WithMessage("key bound must be positive")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	orderNat, err := num.N().FromCardinal(field.Order())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not read the field order")
	}
	order := orderNat.Lift()
	modulus := key.Group().Modulus().Lift()
	const statistical = base.StatisticalSecurityBits
	const computational = base.ComputationalSecurityBits
	maskBound := keyBound.Add(order.Lsh(1)).Lsh(statistical)
	maskRange12 := order.Lsh(statistical + computational)
	responseBound12 := maskRange12.Lsh(1)
	responseBound3 := maskBound.Lsh(statistical + computational + 1)
	modulusBound := order.Lsh(1).Mul(responseBound12).
		Add(order.Mul(responseBound3)).
		Add(keyBound.Mul(responseBound12)).
		Lsh(1)
	name := sigma.Name(fmt.Sprintf("%s_K=%s_G=%x_NPED=%s_S=%x_T=%x", Name, keyBound.String(), group.Generator().Bytes(), key.Group().Modulus().String(), key.S().Bytes(), key.T().Bytes()))
	return &Protocol[E, S]{
		name:              name,
		group:             group,
		field:             field,
		generator:         group.Generator(),
		key:               key,
		prng:              prng,
		order:             order,
		keyBound:          keyBound,
		maskBound:         maskBound,
		maskRanges:        []*num.Int{maskRange12, maskRange12, maskBound.Lsh(statistical + computational)},
		responseBounds:    []*num.Int{responseBound12, responseBound12, responseBound3},
		blindingRange:     modulus.Lsh(statistical),
		blindingMaskRange: modulus.Lsh(2*statistical + computational),
		blindingBound:     modulus.Lsh(2*statistical + computational + 1),
		modulusBound:      modulusBound,
	}, nil
}

// Name returns the protocol identifier, including the public parameters.
func (p *Protocol[E, S]) Name() sigma.Name {
	return p.name
}

// CommitmentKey returns the integer commitment parameters.
func (p *Protocol[E, S]) CommitmentKey() *intcom.CommitmentKey {
	return p.key
}

// KeyBound returns K, the exclusive upper bound on the plaintext of c'_key.
func (p *Protocol[E, S]) KeyBound() *num.Int {
	return p.keyBound
}

// MaskBound returns (K + 2q)·2^κs, the exclusive upper bound of an honest ρ.
func (p *Protocol[E, S]) MaskBound() *num.Int {
	return p.maskBound
}

// BlindingBound returns N_ped·2^(2κs+κc+1), the exclusive upper bound the
// verifier imposes on every response blinding r”_{W_i}.
func (p *Protocol[E, S]) BlindingBound() *num.Int {
	return p.blindingBound
}

// ModulusBound returns the value the Paillier modulus must exceed for
// centred decoding to be exact.
func (p *Protocol[E, S]) ModulusBound() *num.Int {
	return p.modulusBound
}

// SpecialSoundness returns 2.
func (*Protocol[E, S]) SpecialSoundness() uint {
	return specialSoundness
}

// SoundnessError returns the challenge length in bits.
func (*Protocol[E, S]) SoundnessError() uint {
	return ChallengeBytesLength * 8
}

// GetChallengeBytesLength returns the byte length of a challenge.
func (*Protocol[E, S]) GetChallengeBytesLength() int {
	return ChallengeBytesLength
}

// ValidatePublicKey checks the public condition on the Paillier modulus,
// N > ModulusBound. That N also has at least 2048 bits, and that
// gcd(N, φ(N)) = 1, are the key owner's business: in two-party ECDSA N is
// P1's key, proven valid at key generation, and P1 is the verifier here.
func (p *Protocol[E, S]) ValidatePublicKey(publicKey *paillier.PublicKey) error {
	if publicKey == nil {
		return ErrInvalidArgument.WithMessage("public key must not be nil")
	}
	if !p.modulusBound.Compare(publicKey.Group().N().Lift()).IsLessThan() {
		return ErrValidationFailed.WithMessage("Paillier modulus must exceed the %d-bit bound for this key bound", p.modulusBound.TrueLen())
	}
	return nil
}

// EncryptPartialSignature computes P2's last message of the modified
// Lindell17 signing: c = Enc_N(w1·m' + w2·r + w3·q; w4) ⊕ (w1 ⊙ c'_key)
// for the witness (w1, w2, w3, w4) = (k2⁻¹, k2⁻¹·x2, ρ, r_enc) and the
// scaled key ciphertext c'_key, which encrypts r·x1. Its plaintext reduces
// modulo q to k2⁻¹·(m' + r·(x1 + x2)).
func EncryptPartialSignature[S algebra.PrimeFieldElement[S]](publicKey *paillier.PublicKey, scaledKeyCiphertext *paillier.Ciphertext, message, r S, witness *Witness[S]) (*paillier.Ciphertext, error) {
	if publicKey == nil || scaledKeyCiphertext == nil || utils.IsNil(message) || utils.IsNil(r) || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("arguments must not be nil")
	}
	order, err := num.Z().FromCardinal(message.Structure().Order())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not read the field order")
	}
	values, err := witnessValues(witness)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid witness")
	}
	out, err := encryptCombination(publicKey, scaledKeyCiphertext, message, r, order, values, witness.nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not encrypt the partial signature")
	}
	return out, nil
}

// CombineCiphertexts computes ⊕_i (scalars[i] ⊙ ciphertexts[i]) with every
// scalar taken as its canonical integer in [0, q). It forms the scaled key
// ciphertext c'_key when the key share is a combination of component
// ciphertexts: with scalars r·λ_i mod q its plaintext is below
// d·q·max_i(plaintext of ciphertexts[i]) for d components, which is the
// key bound the protocol must be given.
func CombineCiphertexts[S algebra.PrimeFieldElement[S]](publicKey *paillier.PublicKey, ciphertexts []*paillier.Ciphertext, scalars []S) (*paillier.Ciphertext, error) {
	if publicKey == nil || len(ciphertexts) == 0 || len(ciphertexts) != len(scalars) {
		return nil, ErrInvalidArgument.WithMessage("need a public key and one scalar per ciphertext")
	}
	var out *paillier.Ciphertext
	for i, ciphertext := range ciphertexts {
		if ciphertext == nil || utils.IsNil(scalars[i]) {
			return nil, ErrInvalidArgument.WithMessage("ciphertext and scalar %d must not be nil", i)
		}
		scalar, err := num.Z().FromUnsignedNumeric(scalars[i])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not convert scalar %d to an integer", i)
		}
		term, err := publicKey.CiphertextScalarOp(ciphertext, scalar)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not scale ciphertext %d", i)
		}
		if out == nil {
			out = term
			continue
		}
		out, err = publicKey.CiphertextOp(out, term)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not add ciphertext %d", i)
		}
	}
	return out, nil
}

// witnessValues returns (w1, w2, w3) as integers.
func witnessValues[S algebra.PrimeFieldElement[S]](witness *Witness[S]) ([]*num.Int, error) {
	inverseNonce, err := num.Z().FromUnsignedNumeric(witness.inverseNonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not convert w1 to an integer")
	}
	shareTerm, err := num.Z().FromUnsignedNumeric(witness.shareTerm)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not convert w2 to an integer")
	}
	return []*num.Int{inverseNonce, shareTerm, witness.mask.Lift()}, nil
}

// encryptCombination computes Enc_N(a·m' + b·r + c·q; nonce) ⊕ (a ⊙ c'_key)
// for integers (a, b, c) = values. It is the prover's partial signature for
// the witness values, the mask ciphertext for the masks, and the left-hand
// side of the verifier's Paillier check for the responses.
func encryptCombination[S algebra.PrimeFieldElement[S]](publicKey *paillier.PublicKey, scaledKeyCiphertext *paillier.Ciphertext, message, r S, order *num.Int, values []*num.Int, nonce *paillier.Nonce) (*paillier.Ciphertext, error) {
	messageInt, err := num.Z().FromUnsignedNumeric(message)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not convert m' to an integer")
	}
	rInt, err := num.Z().FromUnsignedNumeric(r)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not convert r to an integer")
	}
	combination := values[0].Mul(messageInt).Add(values[1].Mul(rInt)).Add(values[2].Mul(order))
	plaintext, err := paillier.NewPlaintextSymmetric(combination, publicKey.PlaintextGroup().Modulus())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("combination is not a valid plaintext")
	}
	encrypted, err := publicKey.EncryptWithNonce(plaintext, nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot encrypt the combination")
	}
	keyTerm, err := publicKey.CiphertextScalarOp(scaledKeyCiphertext, values[0])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot scale c'_key")
	}
	out, err := publicKey.CiphertextOp(encrypted, keyTerm)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot combine ciphertexts")
	}
	return out, nil
}
