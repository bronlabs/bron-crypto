package wip

import (
	"encoding/binary"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
)

// Reduction is the prover message (L, R) of one halving round.
type Reduction[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	l E
	r E
}

type reductionDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	L E `cbor:"l"`
	R E `cbor:"r"`
}

// NewReduction constructs and validates a reduction message.
func NewReduction[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](l, r E) (*Reduction[E, S], error) {
	if err := validateElement(l); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid L")
	}
	if err := validateElement(r); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid R")
	}
	return &Reduction[E, S]{l: l, r: r}, nil
}

// L returns the left cross term.
func (m *Reduction[E, S]) L() E {
	return m.l
}

// R returns the right cross term.
func (m *Reduction[E, S]) R() E {
	return m.r
}

// Bytes serialises the message for transcript binding.
func (m *Reduction[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, m.l.Bytes())
	return sliceutils.AppendLengthPrefixed(out, m.r.Bytes())
}

// MarshalCBOR serialises the message to CBOR format.
func (m *Reduction[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &reductionDTO[E, S]{L: m.l, R: m.r}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal reduction to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *Reduction[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*reductionDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal reduction from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("reduction DTO must not be nil")
	}
	mm, err := NewReduction[E, S](dto.L, dto.R)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid reduction data")
	}
	*m = *mm
	return nil
}

// BaseCommitment is the prover message (A, B) of the length-one argument.
type BaseCommitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	a E
	b E
}

type baseCommitmentDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	A E `cbor:"a"`
	B E `cbor:"b"`
}

// NewBaseCommitment constructs and validates a base commitment message.
func NewBaseCommitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](a, b E) (*BaseCommitment[E, S], error) {
	if err := validateElement(a); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid A")
	}
	if err := validateElement(b); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid B")
	}
	return &BaseCommitment[E, S]{a: a, b: b}, nil
}

// A returns the first commitment.
func (m *BaseCommitment[E, S]) A() E {
	return m.a
}

// B returns the second commitment.
func (m *BaseCommitment[E, S]) B() E {
	return m.b
}

// Bytes serialises the message for transcript binding.
func (m *BaseCommitment[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, m.a.Bytes())
	return sliceutils.AppendLengthPrefixed(out, m.b.Bytes())
}

// MarshalCBOR serialises the message to CBOR format.
func (m *BaseCommitment[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &baseCommitmentDTO[E, S]{A: m.a, B: m.b}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal base commitment to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *BaseCommitment[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*baseCommitmentDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal base commitment from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("base commitment DTO must not be nil")
	}
	mm, err := NewBaseCommitment[E, S](dto.A, dto.B)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid base commitment data")
	}
	*m = *mm
	return nil
}

// BaseResponse is the prover's final message (r', s', δ').
type BaseResponse[S algebra.PrimeFieldElement[S]] struct {
	rPrime     S
	sPrime     S
	deltaPrime S
}

type baseResponseDTO[S algebra.PrimeFieldElement[S]] struct {
	RPrime     S `cbor:"rPrime"`
	SPrime     S `cbor:"sPrime"`
	DeltaPrime S `cbor:"deltaPrime"`
}

// NewBaseResponse constructs and validates a base response message.
func NewBaseResponse[S algebra.PrimeFieldElement[S]](rPrime, sPrime, deltaPrime S) (*BaseResponse[S], error) {
	if utils.IsNil(rPrime) || utils.IsNil(sPrime) || utils.IsNil(deltaPrime) {
		return nil, ErrInvalidArgument.WithMessage("response scalars must not be nil")
	}
	return &BaseResponse[S]{
		rPrime:     rPrime,
		sPrime:     sPrime,
		deltaPrime: deltaPrime,
	}, nil
}

// RPrime returns r'.
func (m *BaseResponse[S]) RPrime() S {
	return m.rPrime
}

// SPrime returns s'.
func (m *BaseResponse[S]) SPrime() S {
	return m.sPrime
}

// DeltaPrime returns δ'.
func (m *BaseResponse[S]) DeltaPrime() S {
	return m.deltaPrime
}

// Bytes serialises the message for transcript binding.
func (m *BaseResponse[S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, m.rPrime.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, m.sPrime.Bytes())
	return sliceutils.AppendLengthPrefixed(out, m.deltaPrime.Bytes())
}

// MarshalCBOR serialises the message to CBOR format.
func (m *BaseResponse[S]) MarshalCBOR() ([]byte, error) {
	dto := &baseResponseDTO[S]{
		RPrime:     m.rPrime,
		SPrime:     m.sPrime,
		DeltaPrime: m.deltaPrime,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal base response to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *BaseResponse[S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*baseResponseDTO[S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal base response from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("base response DTO must not be nil")
	}
	mm, err := NewBaseResponse[S](dto.RPrime, dto.SPrime, dto.DeltaPrime)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid base response data")
	}
	*m = *mm
	return nil
}

// ProverMessage is one of the prover's messages before the final response:
// either a reduction (L, R) while the vectors are longer than one, or the base
// commitment (A, B) once they have length one. Exactly one part is set.
type ProverMessage[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	reduction *Reduction[E, S]
	base      *BaseCommitment[E, S]
}

type proverMessageDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Reduction *Reduction[E, S]      `cbor:"reduction,omitempty"`
	Base      *BaseCommitment[E, S] `cbor:"base,omitempty"`
}

// NewReductionMessage wraps a reduction message.
func NewReductionMessage[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](reduction *Reduction[E, S]) (*ProverMessage[E, S], error) {
	if reduction == nil {
		return nil, ErrInvalidArgument.WithMessage("reduction must not be nil")
	}
	return &ProverMessage[E, S]{reduction: reduction, base: nil}, nil
}

// NewBaseMessage wraps a base commitment message.
func NewBaseMessage[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](base *BaseCommitment[E, S]) (*ProverMessage[E, S], error) {
	if base == nil {
		return nil, ErrInvalidArgument.WithMessage("base commitment must not be nil")
	}
	return &ProverMessage[E, S]{reduction: nil, base: base}, nil
}

// Reduction returns the reduction part, or nil if the message is a base commitment.
func (m *ProverMessage[E, S]) Reduction() *Reduction[E, S] {
	return m.reduction
}

// Base returns the base commitment part, or nil if the message is a reduction.
func (m *ProverMessage[E, S]) Base() *BaseCommitment[E, S] {
	return m.base
}

// Bytes serialises the message for transcript binding.
func (m *ProverMessage[E, S]) Bytes() []byte {
	if m.reduction != nil {
		return sliceutils.AppendLengthPrefixed([]byte{0}, m.reduction.Bytes())
	}
	return sliceutils.AppendLengthPrefixed([]byte{1}, m.base.Bytes())
}

// MarshalCBOR serialises the message to CBOR format.
func (m *ProverMessage[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &proverMessageDTO[E, S]{Reduction: m.reduction, Base: m.base}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal prover message to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *ProverMessage[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*proverMessageDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal prover message from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("prover message DTO must not be nil")
	}
	var mm *ProverMessage[E, S]
	switch {
	case dto.Reduction != nil && dto.Base == nil:
		mm, err = NewReductionMessage(dto.Reduction)
	case dto.Reduction == nil && dto.Base != nil:
		mm, err = NewBaseMessage(dto.Base)
	default:
		return ErrInvalidArgument.WithMessage("prover message must carry exactly one part")
	}
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid prover message data")
	}
	*m = *mm
	return nil
}

// Proof is the non-interactive argument: the reductions of every halving
// round, the base commitment, and the base response. The challenges are
// recomputed from the transcript by the verifier.
type Proof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	reductions []*Reduction[E, S]
	base       *BaseCommitment[E, S]
	response   *BaseResponse[S]
}

type proofDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Reductions []*Reduction[E, S]    `cbor:"reductions"`
	Base       *BaseCommitment[E, S] `cbor:"base"`
	Response   *BaseResponse[S]      `cbor:"response"`
}

// NewProof assembles and validates a non-interactive proof.
func NewProof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](reductions []*Reduction[E, S], base *BaseCommitment[E, S], response *BaseResponse[S]) (*Proof[E, S], error) {
	if len(reductions) > MaxDepth {
		return nil, ErrInvalidArgument.WithMessage("proof has more than %d reductions", MaxDepth)
	}
	for i, reduction := range reductions {
		if reduction == nil {
			return nil, ErrInvalidArgument.WithMessage("reduction %d must not be nil", i)
		}
	}
	if base == nil || response == nil {
		return nil, ErrInvalidArgument.WithMessage("base commitment and response must not be nil")
	}
	return &Proof[E, S]{
		reductions: slices.Clone(reductions),
		base:       base,
		response:   response,
	}, nil
}

// Reductions returns a copy of the reduction messages.
func (p *Proof[E, S]) Reductions() []*Reduction[E, S] {
	return slices.Clone(p.reductions)
}

// Base returns the base commitment.
func (p *Proof[E, S]) Base() *BaseCommitment[E, S] {
	return p.base
}

// Response returns the base response.
func (p *Proof[E, S]) Response() *BaseResponse[S] {
	return p.response
}

// Bytes serialises the proof.
func (p *Proof[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(len(p.reductions)))
	for _, reduction := range p.reductions {
		out = sliceutils.AppendLengthPrefixed(out, reduction.Bytes())
	}
	out = sliceutils.AppendLengthPrefixed(out, p.base.Bytes())
	return sliceutils.AppendLengthPrefixed(out, p.response.Bytes())
}

// MarshalCBOR serialises the proof to CBOR format.
func (p *Proof[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &proofDTO[E, S]{
		Reductions: p.reductions,
		Base:       p.base,
		Response:   p.response,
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
	pp, err := NewProof(dto.Reductions, dto.Base, dto.Response)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid proof data")
	}
	*p = *pp
	return nil
}
