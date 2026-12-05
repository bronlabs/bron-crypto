package paillierrange

import (
	"encoding/binary"
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/aggrange"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Name identifies the Lindell–Segev Paillier range argument.
const Name = "LINDELL_SEGEV26_PAILLIER_RANGE"

// Parameters are the aggregated range proof parameters (digit width τ, value
// count m, generators). The digits are committed on the Pedersen key (g, h)
// of the range proof, which is also the key of the consistency Σ-protocol.
type Parameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	rng      *aggrange.Parameters[E, S]
	digitKey *pedersencom.CommitmentKey[E, S]
	field    algebra.PrimeField[S]
}

type parametersDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Range *aggrange.Parameters[E, S] `cbor:"range"`
}

// NewParameters wraps aggregated range proof parameters. The scalar field
// must satisfy q > 2^(MaskBits+1) for the consistency Σ-protocol and
// q > 2^(2κc−1) for the range proof.
func NewParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](rangeParams *aggrange.Parameters[E, S]) (*Parameters[E, S], error) {
	if rangeParams == nil {
		return nil, ErrInvalidArgument.WithMessage("range parameters must not be nil")
	}
	digitKey, err := rangeParams.DigitCommitmentKey()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the digit commitment key")
	}
	field := digitKey.WitnessGroup()
	maskBits := consistency.MaskBits(rangeParams.DigitBits(), rangeParams.Count())
	if field.BitLen() < maskBits+2 {
		return nil, ErrInvalidArgument.WithMessage("scalar field must exceed 2^%d", maskBits+1)
	}
	if field.BitLen() < 2*base.ComputationalSecurityBits {
		return nil, ErrInvalidArgument.WithMessage("scalar field must have at least %d bits", 2*base.ComputationalSecurityBits)
	}
	return &Parameters[E, S]{
		rng:      rangeParams,
		digitKey: digitKey,
		field:    field,
	}, nil
}

// ExtractParameters derives parameters for m values of τ bits each by hashing
// transcript output into the group; see aggrange.ExtractParameters.
func ExtractParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, label string, group algebra.PrimeGroup[E, S], digitBits, count int) (*Parameters[E, S], error) {
	rangeParams, err := aggrange.ExtractParameters(tape, label, group, digitBits, count)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract range parameters")
	}
	out, err := NewParameters(rangeParams)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not assemble parameters")
	}
	return out, nil
}

// Range returns the aggregated range proof parameters.
func (p *Parameters[E, S]) Range() *aggrange.Parameters[E, S] {
	return p.rng
}

// Consistency instantiates the consistency Σ-protocol on the digit
// commitment key; prng supplies the prover's masks and the verifier's
// batching coefficients.
func (p *Parameters[E, S]) Consistency(prng io.Reader) (*consistency.Protocol[E, S], error) {
	out, err := consistency.NewProtocol(p.digitKey, p.DigitBits(), p.Count(), prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not instantiate the consistency protocol")
	}
	return out, nil
}

// DigitBits returns τ.
func (p *Parameters[E, S]) DigitBits() int {
	return p.rng.DigitBits()
}

// Count returns m.
func (p *Parameters[E, S]) Count() int {
	return p.rng.Count()
}

// Length returns τ·m, the bit length of the proven range.
func (p *Parameters[E, S]) Length() int {
	return p.rng.Length()
}

// DigitCommitmentKey returns the Pedersen key (g, h) of the digit commitments.
func (p *Parameters[E, S]) DigitCommitmentKey() *pedersencom.CommitmentKey[E, S] {
	return p.digitKey
}

// MaskBits returns the bit length of the consistency Σ-protocol's masks;
// see consistency.MaskBits.
func (p *Parameters[E, S]) MaskBits() int {
	return consistency.MaskBits(p.DigitBits(), p.Count())
}

// MinModulusBits returns the smallest Paillier modulus length the argument
// accepts; see consistency.MinModulusBits.
func (p *Parameters[E, S]) MinModulusBits() int {
	return consistency.MinModulusBits(p.DigitBits(), p.Count())
}

// Bytes serialises the parameters for transcript binding.
func (p *Parameters[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, consistency.ChallengeBits)
	out = binary.BigEndian.AppendUint64(out, consistency.Repetitions)
	out = binary.BigEndian.AppendUint64(out, uint64(p.MaskBits()))
	return sliceutils.AppendLengthPrefixed(out, p.rng.Bytes())
}

// MarshalCBOR serialises the parameters to CBOR format.
func (p *Parameters[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &parametersDTO[E, S]{Range: p.rng}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal parameters to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the parameters. Decoding checks the
// shape of the generators only; see wip.NewParameters for the trust requirement.
func (p *Parameters[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*parametersDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal parameters from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("parameters DTO must not be nil")
	}
	pp, err := NewParameters(dto.Range)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid parameters data")
	}
	*p = *pp
	return nil
}

// commit computes the Pedersen commitment g^{message} h^{blinding}.
func (p *Parameters[E, S]) commit(message, blinding S) (*pedersencom.Commitment[E, S], error) {
	msg, err := pedersencom.NewMessage(message)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form message")
	}
	wit, err := pedersencom.NewWitness(blinding)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form witness")
	}
	out, err := p.digitKey.CommitWithWitness(msg, wit)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot commit")
	}
	return out, nil
}

// Statement is the common input (N, c): a Paillier public key and a
// ciphertext under it. The key owner must have proven gcd(N, φ(N)) = 1
// separately (for example with pailliern); the verifier checks the size and
// small-factor conditions on N itself.
type Statement struct {
	publicKey  *paillier.PublicKey
	ciphertext *paillier.Ciphertext
}

type statementDTO struct {
	PublicKey  *paillier.PublicKey  `cbor:"publicKey"`
	Ciphertext *paillier.Ciphertext `cbor:"ciphertext"`
}

// NewStatement constructs a statement; the ciphertext must be a unit modulo N².
func NewStatement(publicKey *paillier.PublicKey, ciphertext *paillier.Ciphertext) (*Statement, error) {
	if publicKey == nil || ciphertext == nil || ciphertext.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("public key and ciphertext must not be nil")
	}
	if !publicKey.CiphertextGroup().Contains(ciphertext.Value()) {
		return nil, ErrInvalidArgument.WithMessage("ciphertext is not a unit modulo N²")
	}
	return &Statement{publicKey: publicKey, ciphertext: ciphertext}, nil
}

// PublicKey returns the Paillier public key.
func (s *Statement) PublicKey() *paillier.PublicKey {
	return s.publicKey
}

// Ciphertext returns the ciphertext.
func (s *Statement) Ciphertext() *paillier.Ciphertext {
	return s.ciphertext
}

// Bytes serialises the statement for transcript binding.
func (s *Statement) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, s.publicKey.Group().N().BytesBE())
	return sliceutils.AppendLengthPrefixed(out, s.ciphertext.Bytes())
}

// MarshalCBOR serialises the statement to CBOR format.
func (s *Statement) MarshalCBOR() ([]byte, error) {
	dto := &statementDTO{PublicKey: s.publicKey, Ciphertext: s.ciphertext}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal statement to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the statement.
func (s *Statement) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*statementDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal statement from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("statement DTO must not be nil")
	}
	ss, err := NewStatement(dto.PublicKey, dto.Ciphertext)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid statement data")
	}
	*s = *ss
	return nil
}

// Witness is the prover's secret opening (x, ω) with c = Enc_N(x; ω). It is secret material.
type Witness struct {
	value *num.Nat
	nonce *paillier.Nonce
}

// NewWitness constructs a witness. The range of the value and the opening
// are checked against the parameters and the statement by NewProver.
func NewWitness(value *num.Nat, nonce *paillier.Nonce) (*Witness, error) {
	if value == nil || nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("value and nonce must not be nil")
	}
	return &Witness{value: value, nonce: nonce}, nil
}
