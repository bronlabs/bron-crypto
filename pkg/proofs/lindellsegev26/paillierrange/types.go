package paillierrange

import (
	"encoding/binary"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/aggrange"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
)

// validateDigits checks that a received digit commitment vector is non-empty
// and consists of non-nil elements of the prime-order group.
func validateDigits[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](digits []*pedersencom.Commitment[E, S]) error {
	if len(digits) == 0 {
		return ErrInvalidArgument.WithMessage("at least one digit commitment is required")
	}
	for j, digit := range digits {
		if digit == nil || utils.IsNil(digit.Value()) || !digit.Value().IsTorsionFree() {
			return ErrInvalidArgument.WithMessage("digit commitment %d is invalid", j)
		}
	}
	return nil
}

// digitsBytes serialises digit commitments for transcript binding.
func digitsBytes[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](digits []*pedersencom.Commitment[E, S]) []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(len(digits)))
	for _, digit := range digits {
		out = sliceutils.AppendLengthPrefixed(out, digit.Value().Bytes())
	}
	return out
}

// Round1Message bundles the prover's first messages: the digit commitments
// P_j, the consistency Σ-protocol commitment and the range proof's bit
// commitment, which run in parallel.
type Round1Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	digits      []*pedersencom.Commitment[E, S]
	consistency *consistency.Commitment[E, S]
	bits        *aggrange.BitCommitment[E, S]
}

type round1MessageDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Digits      []*pedersencom.Commitment[E, S] `cbor:"digits"`
	Consistency *consistency.Commitment[E, S]   `cbor:"consistency"`
	Bits        *aggrange.BitCommitment[E, S]   `cbor:"bits"`
}

// NewRound1Message wraps the three first messages.
func NewRound1Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](digits []*pedersencom.Commitment[E, S], consistencyCommitment *consistency.Commitment[E, S], bits *aggrange.BitCommitment[E, S]) (*Round1Message[E, S], error) {
	if err := validateDigits(digits); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid digit commitments")
	}
	if consistencyCommitment == nil || bits == nil {
		return nil, ErrInvalidArgument.WithMessage("consistency commitment and bit commitment must not be nil")
	}
	return &Round1Message[E, S]{
		digits:      slices.Clone(digits),
		consistency: consistencyCommitment,
		bits:        bits,
	}, nil
}

// Digits returns a copy of the digit commitments P_j.
func (m *Round1Message[E, S]) Digits() []*pedersencom.Commitment[E, S] {
	return slices.Clone(m.digits)
}

// Consistency returns the Σ-protocol commitment.
func (m *Round1Message[E, S]) Consistency() *consistency.Commitment[E, S] {
	return m.consistency
}

// Bits returns the range proof's bit commitment.
func (m *Round1Message[E, S]) Bits() *aggrange.BitCommitment[E, S] {
	return m.bits
}

// MarshalCBOR serialises the message to CBOR format.
func (m *Round1Message[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &round1MessageDTO[E, S]{Digits: m.digits, Consistency: m.consistency, Bits: m.bits}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal round 1 message to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *Round1Message[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*round1MessageDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal round 1 message from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("round 1 message DTO must not be nil")
	}
	mm, err := NewRound1Message(dto.Digits, dto.Consistency, dto.Bits)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid round 1 message data")
	}
	*m = *mm
	return nil
}

// Challenge bundles the verifier's challenges: the t·ℓ challenge bits of the
// consistency Σ-protocol and (y, z) of the aggregated range proof.
type Challenge[S algebra.PrimeFieldElement[S]] struct {
	consistency sigma.ChallengeBytes
	rng         *aggrange.Challenge[S]
}

type challengeDTO[S algebra.PrimeFieldElement[S]] struct {
	Consistency []byte                 `cbor:"consistency"`
	Range       *aggrange.Challenge[S] `cbor:"range"`
}

// NewChallenge wraps the two challenges.
func NewChallenge[S algebra.PrimeFieldElement[S]](consistencyChallenge []byte, rng *aggrange.Challenge[S]) (*Challenge[S], error) {
	if len(consistencyChallenge) != consistency.ChallengeBytesLength {
		return nil, ErrInvalidArgument.WithMessage("consistency challenge must have %d bytes", consistency.ChallengeBytesLength)
	}
	if rng == nil {
		return nil, ErrInvalidArgument.WithMessage("range challenge must not be nil")
	}
	return &Challenge[S]{consistency: slices.Clone(consistencyChallenge), rng: rng}, nil
}

// Consistency returns the Σ-protocol challenge bytes.
func (c *Challenge[S]) Consistency() sigma.ChallengeBytes {
	return slices.Clone(c.consistency)
}

// Range returns the range proof's challenge.
func (c *Challenge[S]) Range() *aggrange.Challenge[S] {
	return c.rng
}

// MarshalCBOR serialises the challenge to CBOR format.
func (c *Challenge[S]) MarshalCBOR() ([]byte, error) {
	dto := &challengeDTO[S]{Consistency: c.consistency, Range: c.rng}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal challenge to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the challenge.
func (c *Challenge[S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*challengeDTO[S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal challenge from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("challenge DTO must not be nil")
	}
	cc, err := NewChallenge(dto.Consistency, dto.Range)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge data")
	}
	*c = *cc
	return nil
}

// Round2Message bundles the Σ-protocol response with the first message of
// the range proof's inner wip argument.
type Round2Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	consistency *consistency.Response[S]
	inner       *wip.ProverMessage[E, S]
}

type round2MessageDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Consistency *consistency.Response[S] `cbor:"consistency"`
	Inner       *wip.ProverMessage[E, S] `cbor:"inner"`
}

// NewRound2Message wraps the two messages.
func NewRound2Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](consistencyResponse *consistency.Response[S], inner *wip.ProverMessage[E, S]) (*Round2Message[E, S], error) {
	if consistencyResponse == nil || inner == nil {
		return nil, ErrInvalidArgument.WithMessage("both parts must not be nil")
	}
	return &Round2Message[E, S]{consistency: consistencyResponse, inner: inner}, nil
}

// Consistency returns the Σ-protocol response.
func (m *Round2Message[E, S]) Consistency() *consistency.Response[S] {
	return m.consistency
}

// Inner returns the first wip message.
func (m *Round2Message[E, S]) Inner() *wip.ProverMessage[E, S] {
	return m.inner
}

// MarshalCBOR serialises the message to CBOR format.
func (m *Round2Message[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &round2MessageDTO[E, S]{Consistency: m.consistency, Inner: m.inner}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal round 2 message to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *Round2Message[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*round2MessageDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal round 2 message from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("round 2 message DTO must not be nil")
	}
	mm, err := NewRound2Message(dto.Consistency, dto.Inner)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid round 2 message data")
	}
	*m = *mm
	return nil
}

// Proof is the non-interactive argument: the digit commitments, the
// Σ-protocol commitment and response, and the aggregated range proof on the
// digit commitments.
type Proof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	digits     []*pedersencom.Commitment[E, S]
	commitment *consistency.Commitment[E, S]
	response   *consistency.Response[S]
	rangeProof *aggrange.Proof[E, S]
}

type proofDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Digits     []*pedersencom.Commitment[E, S] `cbor:"digits"`
	Commitment *consistency.Commitment[E, S]   `cbor:"commitment"`
	Response   *consistency.Response[S]        `cbor:"response"`
	RangeProof *aggrange.Proof[E, S]           `cbor:"rangeProof"`
}

// NewProof assembles and validates a non-interactive proof.
func NewProof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](digits []*pedersencom.Commitment[E, S], commitment *consistency.Commitment[E, S], response *consistency.Response[S], rangeProof *aggrange.Proof[E, S]) (*Proof[E, S], error) {
	if err := validateDigits(digits); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid digit commitments")
	}
	if commitment == nil || response == nil || rangeProof == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment, response and range proof must not be nil")
	}
	if len(commitment.Masks()[0]) != len(digits) || len(response.Integers()[0]) != len(digits) {
		return nil, ErrInvalidArgument.WithMessage("commitment and response must carry %d digits", len(digits))
	}
	return &Proof[E, S]{
		digits:     slices.Clone(digits),
		commitment: commitment,
		response:   response,
		rangeProof: rangeProof,
	}, nil
}

// Digits returns a copy of the digit commitments P_j.
func (p *Proof[E, S]) Digits() []*pedersencom.Commitment[E, S] {
	return slices.Clone(p.digits)
}

// Commitment returns the Σ-protocol commitment.
func (p *Proof[E, S]) Commitment() *consistency.Commitment[E, S] {
	return p.commitment
}

// Response returns the Σ-protocol response.
func (p *Proof[E, S]) Response() *consistency.Response[S] {
	return p.response
}

// RangeProof returns the aggregated range proof.
func (p *Proof[E, S]) RangeProof() *aggrange.Proof[E, S] {
	return p.rangeProof
}

// Bytes serialises the proof.
func (p *Proof[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, digitsBytes(p.digits))
	out = sliceutils.AppendLengthPrefixed(out, p.commitment.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, p.response.Bytes())
	return sliceutils.AppendLengthPrefixed(out, p.rangeProof.Bytes())
}

// MarshalCBOR serialises the proof to CBOR format.
func (p *Proof[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &proofDTO[E, S]{
		Digits:     p.digits,
		Commitment: p.commitment,
		Response:   p.response,
		RangeProof: p.rangeProof,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal proof to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the proof.
func (p *Proof[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*proofDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal proof from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("proof DTO must not be nil")
	}
	pp, err := NewProof(dto.Digits, dto.Commitment, dto.Response, dto.RangeProof)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid proof data")
	}
	*p = *pp
	return nil
}
