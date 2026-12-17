package consistency

import (
	"fmt"
	"io"
	"math/bits"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
)

const (
	// Name identifies the Lindell–Segev Paillier–Pedersen consistency Σ-protocol.
	Name = "LINDELL_SEGEV26_CONSISTENCY"

	// ChallengeBits is ℓ, the width of each repetition's challenge. It is
	// small so that the extractor only needs N to have no prime factor below
	// 2^ℓ, which the verifier checks by trial division.
	ChallengeBits = 16
	// Repetitions is t = ⌈κc / ℓ⌉, the number of parallel repetitions needed
	// for computational soundness under Fiat–Shamir.
	Repetitions = (base.ComputationalSecurityBits + ChallengeBits - 1) / ChallengeBits
	// ChallengeBytesLength is the byte length of a challenge: t·ℓ bits.
	ChallengeBytesLength = Repetitions * ChallengeBits / 8

	// specialSoundness: two accepting transcripts with distinct challenges
	// differ in at least one repetition, which is enough to extract.
	specialSoundness = 2
)

// MaskBits returns τ + ℓ + κs + ⌈log2(t·m)⌉, the bit length of the integer
// masks r_{i,j} and the bound on the response integers d_{i,j}.
func MaskBits(digitBits, count int) int {
	return digitBits + ChallengeBits + base.StatisticalSecurityBits + bits.Len(uint(Repetitions*count-1))
}

// MinModulusBits returns τ(m−1) + MaskBits + 2, the smallest Paillier modulus
// length for which every plaintext Σ_j d_{i,j}·2^(τ·j) of the protocol stays
// below N.
func MinModulusBits(digitBits, count int) int {
	return digitBits*(count-1) + MaskBits(digitBits, count) + 2
}

// Protocol is the consistency Σ-protocol for a Pedersen key (g, h), a digit
// width τ and a digit count m. Values are committed on the key as
// P_j = g^{x_j} h^{ρ_j}.
type Protocol[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	name  sigma.Name
	key   *pedersencom.CommitmentKey[E, S]
	group algebra.PrimeGroup[E, S]
	field algebra.PrimeField[S]

	digitBits int
	count     int
	// rangeBound is 2^(τ·m), the exclusive upper bound of the proven range.
	rangeBound *num.Nat
	// maskBits is MaskBits(τ, m); masks are sampled below
	// maskBound = 2^maskBits and response integers must not exceed it.
	maskBits       int
	maskBound      *num.Nat
	minModulusBits int

	prng io.Reader
}

// NewProtocol constructs the protocol. The scalar field of the key must
// satisfy q > 2^(MaskBits+1) and τ must be below its bit length so that every
// digit is a field element. prng must be cryptographically secure; it supplies
// the prover's masks and the verifier's batching coefficients.
func NewProtocol[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](key *pedersencom.CommitmentKey[E, S], digitBits, count int, prng io.Reader) (*Protocol[E, S], error) {
	if key == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment key must not be nil")
	}
	if digitBits < 1 || count < 1 {
		return nil, ErrInvalidArgument.WithMessage("digit width and count must be positive")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	field := key.WitnessGroup()
	if digitBits >= field.BitLen() {
		return nil, ErrInvalidArgument.WithMessage("digit width must be below the field bit length")
	}
	maskBits := MaskBits(digitBits, count)
	if field.BitLen() < maskBits+2 {
		return nil, ErrInvalidArgument.WithMessage("scalar field must exceed 2^%d", maskBits+1)
	}
	name := sigma.Name(fmt.Sprintf("%s_TAU=%d_M=%d_G=%x_H=%x", Name, digitBits, count, key.G().Bytes(), key.H().Bytes()))
	return &Protocol[E, S]{
		name:           name,
		key:            key,
		group:          key.CommitmentGroup(),
		field:          field,
		digitBits:      digitBits,
		count:          count,
		rangeBound:     num.N().One().Lsh(uint(digitBits * count)),
		maskBits:       maskBits,
		maskBound:      num.N().One().Lsh(uint(maskBits)),
		minModulusBits: MinModulusBits(digitBits, count),
		prng:           prng,
	}, nil
}

// Name returns the protocol identifier, including the public parameters.
func (p *Protocol[E, S]) Name() sigma.Name {
	return p.name
}

// Key returns the Pedersen key (g, h) of the digit commitments.
func (p *Protocol[E, S]) Key() *pedersencom.CommitmentKey[E, S] {
	return p.key
}

// DigitBits returns τ.
func (p *Protocol[E, S]) DigitBits() int {
	return p.digitBits
}

// Count returns m.
func (p *Protocol[E, S]) Count() int {
	return p.count
}

// Length returns τ·m, the bit length of the values the protocol handles.
func (p *Protocol[E, S]) Length() int {
	return p.digitBits * p.count
}

// MaskBits returns MaskBits(τ, m).
func (p *Protocol[E, S]) MaskBits() int {
	return p.maskBits
}

// MinModulusBits returns MinModulusBits(τ, m).
func (p *Protocol[E, S]) MinModulusBits() int {
	return p.minModulusBits
}

// SpecialSoundness returns 2: two accepting transcripts with distinct
// challenges suffice for extraction.
func (*Protocol[E, S]) SpecialSoundness() uint {
	return specialSoundness
}

// SoundnessError returns t·ℓ: a cheating prover must guess all t challenges.
func (*Protocol[E, S]) SoundnessError() uint {
	return Repetitions * ChallengeBits
}

// GetChallengeBytesLength returns the byte length of a challenge.
func (*Protocol[E, S]) GetChallengeBytesLength() int {
	return ChallengeBytesLength
}
