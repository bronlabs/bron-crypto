package edwards448

import (
	"encoding"
	"sync"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	edwards448Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448/impl"
	h2c "github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/traits"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/cardinal"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/numct"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
)

const (
	// ScalarFieldName is the scalar field name.
	ScalarFieldName = "edwards448Fq"
	// ClampedScalarBytes is the size of the RFC 8032 Ed448 secret scalar buffer (Section 5.2.5).
	ClampedScalarBytes = 57
)

var (
	_ algebra.PrimeField[*Scalar]        = (*ScalarField)(nil)
	_ algebra.PrimeFieldElement[*Scalar] = (*Scalar)(nil)
	_ encoding.BinaryMarshaler           = (*Scalar)(nil)
	_ encoding.BinaryUnmarshaler         = (*Scalar)(nil)

	scalarFieldInitOnce sync.Once
	scalarFieldInstance *ScalarField
	scalarFieldOrder    *numct.Modulus
)

func scalarFieldInit() {
	scalarFieldOrder, _ = numct.NewModulusFromBytesBE(sliceutils.Reversed(edwards448Impl.FqModulus[:]))
	//nolint:exhaustruct // no need for a trait
	scalarFieldInstance = &ScalarField{}
}

// ScalarField represents the scalar field, i.e. the integers modulo the prime subgroup order.
type ScalarField struct {
	traits.PrimeFieldTrait[*edwards448Impl.Fq, *Scalar, Scalar]
}

// NewScalarField returns the scalar field instance.
func NewScalarField() *ScalarField {
	scalarFieldInitOnce.Do(scalarFieldInit)
	return scalarFieldInstance
}

// Name returns the name of the structure.
func (*ScalarField) Name() string {
	return ScalarFieldName
}

// Order returns the group or field order.
func (*ScalarField) Order() cardinal.Cardinal {
	return cardinal.NewFromNumeric(scalarFieldOrder.Nat())
}

// Characteristic returns the field characteristic.
func (*ScalarField) Characteristic() cardinal.Cardinal {
	return cardinal.NewFromNumeric(scalarFieldOrder.Nat())
}

// Hash maps input bytes to an element or point.
func (*ScalarField) Hash(bytes []byte) (*Scalar, error) {
	var e [1]edwards448Impl.Fq
	h2c.HashToField(e[:], edwards448Impl.CurveHasherParams{}, base.Hash2CurveAppTag+Hash2CurveScalarSuite, bytes)

	var s Scalar
	s.V.Set(&e[0])
	return &s, nil
}

// FromBytesBEReduce reduces a big-endian integer into the field.
func (f *ScalarField) FromBytesBEReduce(input []byte) (*Scalar, error) {
	var v numct.Nat
	var nNat numct.Nat
	nNat.SetBytes(input)
	scalarFieldOrder.Mod(&v, &nNat)
	vBytes := v.Bytes()
	out, err := f.FromBytesBE(vBytes)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to convert reduced bytes into field element")
	}
	return out, nil
}

// ElementSize returns the element size in bytes.
func (*ScalarField) ElementSize() int {
	return edwards448Impl.FqBytes
}

// WideElementSize returns the wide element size in bytes.
func (*ScalarField) WideElementSize() int {
	return edwards448Impl.FqWideBytes
}

// BitLen returns the field modulus bit length.
func (*ScalarField) BitLen() int {
	return edwards448Impl.FqBits
}

// FromClampedBytes derives the Ed448 secret scalar from the first 57 bytes of the
// SHAKE256 digest of a private key, as in RFC 8032, Section 5.2.5: the two least
// significant bits of the first byte are cleared, the last byte is cleared, the
// most significant bit of the penultimate byte is set, and the little-endian
// result is reduced modulo the subgroup order. The input is secret.
func (*ScalarField) FromClampedBytes(data []byte) (*Scalar, error) {
	if len(data) != ClampedScalarBytes {
		return nil, curves.ErrInvalidLength.WithMessage("clamped scalar must be 57 bytes")
	}

	var clone [ClampedScalarBytes]byte
	copy(clone[:], data)
	clone[0] &= 252
	clone[ClampedScalarBytes-1] = 0
	clone[ClampedScalarBytes-2] |= 128

	var s Scalar
	if ok := s.V.SetBytesWide(clone[:]); ok == ct.False {
		return nil, curves.ErrFailed.WithMessage("failed to set scalar from bytes")
	}
	return &s, nil
}

// Scalar represents a scalar field element.
type Scalar struct {
	traits.PrimeFieldElementTrait[*edwards448Impl.Fq, edwards448Impl.Fq, *Scalar, Scalar]
}

// NewScalar returns a new scalar.
func NewScalar(v uint64) *Scalar {
	var s Scalar
	s.V.SetUint64(v)
	return &s
}

// Structure returns the algebraic structure for the receiver.
func (*Scalar) Structure() algebra.Structure[*Scalar] {
	return NewScalarField()
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (fe *Scalar) MarshalBinary() (data []byte, err error) {
	return fe.V.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (fe *Scalar) UnmarshalBinary(data []byte) error {
	if ok := fe.V.SetBytes(data); ok == 0 {
		return curves.ErrSerialisation.WithMessage("failed to unmarshal field element")
	}

	return nil
}
