package edwards25519

import (
	"github.com/fxamacker/cbor/v2"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/serde"
)

var (
	_ cbor.Marshaler   = (*BaseFieldElement)(nil)
	_ cbor.Unmarshaler = (*BaseFieldElement)(nil)
	_ cbor.Marshaler   = (*Scalar)(nil)
	_ cbor.Unmarshaler = (*Scalar)(nil)
	_ cbor.Marshaler   = (*Point)(nil)
	_ cbor.Unmarshaler = (*Point)(nil)
	_ cbor.Marshaler   = (*PrimeSubGroupPoint)(nil)
	_ cbor.Unmarshaler = (*PrimeSubGroupPoint)(nil)
)

type baseFieldDTO struct {
	BaseFieldBytes []byte `cbor:"fieldBytes"`
}

// MarshalCBOR implements cbor.Marshaler.
func (fe *BaseFieldElement) MarshalCBOR() ([]byte, error) {
	dto := &baseFieldDTO{BaseFieldBytes: fe.Bytes()}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal base field element")
	}
	return data, nil
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (fe *BaseFieldElement) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*baseFieldDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal base field element")
	}

	bfe, err := NewBaseField().FromBytes(dto.BaseFieldBytes)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot deserialize base field element")
	}
	fe.V.Set(&bfe.V)
	return nil
}

type scalarDTO struct {
	ScalarBytes []byte `cbor:"fieldBytes"`
}

// MarshalCBOR implements cbor.Marshaler.
func (fe *Scalar) MarshalCBOR() ([]byte, error) {
	dto := &scalarDTO{ScalarBytes: fe.Bytes()}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal scalar")
	}
	return data, nil
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (fe *Scalar) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*scalarDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal scalar")
	}

	s, err := NewScalarField().FromBytes(dto.ScalarBytes)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot deserialize scalar")
	}
	fe.V.Set(&s.V)
	return nil
}

type pointDTO struct {
	AffineCompressedBytes []byte `cbor:"compressedBytes"`
}

// MarshalCBOR implements cbor.Marshaler.
func (p *Point) MarshalCBOR() ([]byte, error) {
	dto := &pointDTO{AffineCompressedBytes: p.ToCompressed()}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal point")
	}
	return data, nil
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (p *Point) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*pointDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal point")
	}

	pp, err := NewCurve().FromCompressed(dto.AffineCompressedBytes)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot deserialize point")
	}
	p.V.Set(&pp.V)
	return nil
}

// MarshalCBOR implements cbor.Marshaler.
func (p *PrimeSubGroupPoint) MarshalCBOR() ([]byte, error) {
	dto := &pointDTO{AffineCompressedBytes: p.ToCompressed()}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal point")
	}
	return data, nil
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (p *PrimeSubGroupPoint) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*pointDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal point")
	}

	pp, err := NewPrimeSubGroup().FromCompressed(dto.AffineCompressedBytes)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot deserialize point")
	}
	p.V.Set(&pp.V)
	return nil
}
