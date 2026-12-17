package pdl

import (
	"encoding/binary"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Name identifies the Lindell–Segev PDL argument.
const Name = "LINDELL_SEGEV26_PDL"

// Parameters are the Paillier range argument parameters (digit width τ,
// value count m, generators). The discrete logarithm is taken with respect
// to the group's canonical generator.
type Parameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	rng   *paillierrange.Parameters[E, S]
	group algebra.PrimeGroup[E, S]
	field algebra.PrimeField[S]
}

type parametersDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Range *paillierrange.Parameters[E, S] `cbor:"range"`
}

// NewParameters wraps Paillier range argument parameters.
func NewParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](rangeParams *paillierrange.Parameters[E, S]) (*Parameters[E, S], error) {
	if rangeParams == nil {
		return nil, ErrInvalidArgument.WithMessage("range parameters must not be nil")
	}
	key := rangeParams.DigitCommitmentKey()
	return &Parameters[E, S]{
		rng:   rangeParams,
		group: key.CommitmentGroup(),
		field: key.WitnessGroup(),
	}, nil
}

// ExtractParameters derives parameters for a range of τ·m bits by hashing
// transcript output into the group; see paillierrange.ExtractParameters.
func ExtractParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, label string, group algebra.PrimeGroup[E, S], digitBits, count int) (*Parameters[E, S], error) {
	rangeParams, err := paillierrange.ExtractParameters(tape, label, group, digitBits, count)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract range parameters")
	}
	out, err := NewParameters(rangeParams)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not assemble parameters")
	}
	return out, nil
}

// Range returns the Paillier range argument parameters.
func (p *Parameters[E, S]) Range() *paillierrange.Parameters[E, S] {
	return p.rng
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

// Bytes serialises the parameters for transcript binding.
func (p *Parameters[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, base.StatisticalSecurityBits)
	out = sliceutils.AppendLengthPrefixed(out, p.group.Generator().Bytes())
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
