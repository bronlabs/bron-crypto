package edwards448

import (
	"encoding"
	"fmt"
	"hash/fnv"
	"slices"
	"sync"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	aimpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl"
	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	edwards448Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/traits"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/cardinal"
)

const (
	// CurveName is the curve name.
	CurveName = "edwards448"
	// Hash2CurveSuite is the hash-to-curve suite string (RFC 9380, Section 8.6).
	Hash2CurveSuite = "edwards448_XOF:SHAKE256_ELL2_RO_"
	// Hash2CurveScalarSuite is the hash-to-curve scalar suite string.
	Hash2CurveScalarSuite = "edwards448_XOF:SHAKE256_ELL2_RO_SC_"

	// compressedPointBytes is the RFC 8032 point encoding size: y plus one byte carrying the sign of x.
	compressedPointBytes = edwards448Impl.FpBytes + 1
	// uncompressedPointBytes is the size of the y || x little-endian encoding.
	uncompressedPointBytes = 2 * edwards448Impl.FpBytes
	// signByteMask selects the sign bit of the last compressed byte; the other bits must be zero.
	signByteMask = 0x80
)

var (
	_ curves.EllipticCurve[*Point, *BaseFieldElement, *Scalar] = (*Curve)(nil)
	_ curves.ECPoint[*Point, *BaseFieldElement, *Scalar]       = (*Point)(nil)
	_ encoding.BinaryMarshaler                                 = (*Point)(nil)
	_ encoding.BinaryUnmarshaler                               = (*Point)(nil)

	curveInstance *Curve
	curveInitOnce sync.Once
)

// Curve represents the full edwards448 group, including its cofactor-4 torsion.
type Curve struct {
	traits.CurveTrait[*edwards448Impl.Fp, *edwards448Impl.Point, *Point, Point]
}

// NewCurve returns the curve instance.
func NewCurve() *Curve {
	curveInitOnce.Do(func() {
		//nolint:exhaustruct // no need for a trait
		curveInstance = &Curve{}
	})

	return curveInstance
}

// Name returns the name of the structure.
func (*Curve) Name() string {
	return CurveName
}

// ElementSize returns the element size in bytes.
func (*Curve) ElementSize() int {
	return compressedPointBytes
}

// WideElementSize returns the wide element size in bytes.
func (*Curve) WideElementSize() int {
	return int(^uint(0) >> 1)
}

// FromWideBytes decodes an element from wide bytes.
func (c *Curve) FromWideBytes(input []byte) (*Point, error) {
	return c.Hash(input)
}

// Cofactor returns the curve cofactor.
func (*Curve) Cofactor() cardinal.Cardinal {
	return cardinal.New(4)
}

// Order returns the prime subgroup order.
func (*Curve) Order() cardinal.Cardinal {
	return NewScalarField().Order()
}

// FromCompressed decodes a point from its 57-byte encoding as in RFC 8032, Section 5.2.3.
// The y-coordinate must be canonical, the last byte may only carry the sign bit,
// and a set sign bit with x = 0 is rejected, so every point has exactly one encoding.
func (*Curve) FromCompressed(inBytes []byte) (*Point, error) {
	if len(inBytes) != compressedPointBytes {
		return nil, curves.ErrInvalidLength.WithMessage("input must be 57 bytes long")
	}
	if inBytes[compressedPointBytes-1]&^signByteMask != 0 {
		return nil, curves.ErrFailed.WithMessage("invalid point")
	}
	xIsOdd := ct.Bool(inBytes[compressedPointBytes-1] >> 7)

	var y BaseFieldElement
	if ok := y.V.SetBytes(inBytes[:edwards448Impl.FpBytes]); ok != ct.True {
		return nil, curves.ErrFailed.WithMessage("invalid point")
	}

	result := new(Point)
	if ok := result.V.SetFromAffineY(&y.V); ok != ct.True {
		return nil, curves.ErrFailed.WithMessage("invalid point")
	}
	// SetFromAffineY leaves Z = 1, so X is the affine x-coordinate.
	x := &result.V.X
	if x.IsZero() == ct.True && xIsOdd == ct.True {
		return nil, curves.ErrFailed.WithMessage("invalid point")
	}
	if fieldsImpl.IsOdd(x) != xIsOdd {
		result = result.Neg()
	}

	return result, nil
}

// FromBytes decodes an element from bytes.
func (c *Curve) FromBytes(input []byte) (*Point, error) {
	return c.FromCompressed(input)
}

// FromUncompressed decodes a point from the little-endian y || x encoding.
func (*Curve) FromUncompressed(inBytes []byte) (*Point, error) {
	if len(inBytes) != uncompressedPointBytes {
		return nil, curves.ErrInvalidLength.WithMessage("invalid byte sequence")
	}
	yBytes := inBytes[:edwards448Impl.FpBytes]
	xBytes := inBytes[edwards448Impl.FpBytes:]

	var x, y BaseFieldElement
	if ok := x.V.SetBytes(xBytes); ok != ct.True {
		return nil, curves.ErrInvalidCoordinates.WithMessage("x")
	}
	if ok := y.V.SetBytes(yBytes); ok != ct.True {
		return nil, curves.ErrInvalidCoordinates.WithMessage("y")
	}

	result := new(Point)
	if ok := result.V.SetAffine(&x.V, &y.V); ok != ct.True {
		return nil, curves.ErrInvalidCoordinates.WithMessage("x/y")
	}

	return result, nil
}

// FromAffine builds a point from affine coordinates.
func (*Curve) FromAffine(x, y *BaseFieldElement) (*Point, error) {
	var p Point
	if ok := p.V.SetAffine(&x.V, &y.V); ok != ct.True {
		return nil, curves.ErrInvalidCoordinates.WithMessage("x/y")
	}
	return &p, nil
}

// Hash maps input bytes to a point of the prime subgroup.
func (c *Curve) Hash(bytes []byte) (*Point, error) {
	return c.HashWithDst(base.Hash2CurveAppTag+Hash2CurveSuite, bytes)
}

// HashWithDst maps input bytes to a point of the prime subgroup with a custom DST.
func (*Curve) HashWithDst(dst string, bytes []byte) (*Point, error) {
	var p Point
	p.V.Hash(dst, bytes)
	return &p, nil
}

// ScalarRing returns the scalar ring.
func (*Curve) ScalarRing() algebra.ZModLike[*Scalar] {
	return NewScalarField()
}

// ScalarStructure returns the scalar structure.
func (*Curve) ScalarStructure() algebra.Structure[*Scalar] {
	return NewScalarField()
}

// BaseStructure returns the base field structure.
func (*Curve) BaseStructure() algebra.Structure[*BaseFieldElement] {
	return NewBaseField()
}

// BaseField returns the base field.
func (*Curve) BaseField() algebra.FiniteField[*BaseFieldElement] {
	return NewBaseField()
}

// MultiScalarOp computes a multiscalar operation.
func (c *Curve) MultiScalarOp(scalars []*Scalar, points []*Point) (*Point, error) {
	return c.MultiScalarMul(scalars, points)
}

// MultiScalarMul computes a multiscalar multiplication.
func (*Curve) MultiScalarMul(scalars []*Scalar, points []*Point) (*Point, error) {
	if len(scalars) != len(points) {
		return nil, curves.ErrInvalidLength.WithMessage("mismatched lengths of scalars and points")
	}
	var result Point
	scs := make([][]byte, len(scalars))
	pts := make([]*edwards448Impl.Point, len(points))
	for i := range points {
		pts[i] = &points[i].V
		scs[i] = scalars[i].V.Bytes()
	}
	aimpl.MultiScalarMulLowLevel(&result.V, pts, scs)
	return &result, nil
}

// Point represents a curve point.
type Point struct {
	traits.PointTrait[*edwards448Impl.Fp, *edwards448Impl.Point, edwards448Impl.Point, *Point, Point]
}

// HashCode returns a hash code for the receiver.
func (p *Point) HashCode() base.HashCode {
	h := fnv.New64a()
	_, _ = h.Write(p.ToCompressed())
	return base.HashCode(h.Sum64())
}

// Structure returns the algebraic structure for the receiver.
func (*Point) Structure() algebra.Structure[*Point] {
	return NewCurve()
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (p *Point) MarshalBinary() (data []byte, err error) {
	return p.ToCompressed(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (p *Point) UnmarshalBinary(data []byte) error {
	pp, err := NewCurve().FromCompressed(data)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot deserialize point")
	}

	p.V.Set(&pp.V)
	return nil
}

// ToCompressed encodes the point as in RFC 8032, Section 5.2.2: the little-endian
// y-coordinate in 56 bytes followed by a byte whose most significant bit is the
// least significant bit of x.
func (p *Point) ToCompressed() []byte {
	var x, y BaseFieldElement
	_ = p.V.ToAffine(&x.V, &y.V)
	out := make([]byte, compressedPointBytes)
	copy(out, y.V.Bytes())
	out[compressedPointBytes-1] = byte(fieldsImpl.IsOdd(&x.V) << 7)
	return out
}

// ToUncompressed encodes the point as little-endian y || x.
func (p *Point) ToUncompressed() []byte {
	var x, y BaseFieldElement
	_ = p.V.ToAffine(&x.V, &y.V)

	return slices.Concat(y.V.Bytes(), x.V.Bytes())
}

// AffineX returns the affine x-coordinate.
func (p *Point) AffineX() (*BaseFieldElement, error) {
	if p.IsZero() {
		return nil, curves.ErrFailed.WithMessage("point is identity")
	}
	var x, y BaseFieldElement
	if ok := p.V.ToAffine(&x.V, &y.V); ok == 0 {
		panic("this should never happen - failed to convert point to affine")
	}

	return &x, nil
}

// AffineY returns the affine y-coordinate.
func (p *Point) AffineY() (*BaseFieldElement, error) {
	if p.IsZero() {
		return nil, curves.ErrFailed.WithMessage("point is identity")
	}

	var x, y BaseFieldElement
	if ok := p.V.ToAffine(&x.V, &y.V); ok == 0 {
		panic("this should never happen - failed to convert point to affine")
	}

	return &y, nil
}

// ScalarOp adds a scalar multiple of q to the receiver.
func (p *Point) ScalarOp(sc *Scalar) *Point {
	return p.ScalarMul(sc)
}

// ScalarMul multiplies the point by a scalar.
func (p *Point) ScalarMul(actor *Scalar) *Point {
	var result Point
	aimpl.ScalarMulLowLevel(&result.V, &p.V, actor.V.Bytes())
	return &result
}

// IsTorsionFree reports whether the point lies in the prime-order subgroup.
func (p *Point) IsTorsionFree() bool {
	primeOrderBytes := NewScalarField().Order().Bytes()
	slices.Reverse(primeOrderBytes)
	var e edwards448Impl.Point
	aimpl.ScalarMulLowLevel(&e, &p.V, primeOrderBytes)
	return e.IsZero() == 1
}

// Bytes returns the canonical byte encoding.
func (p *Point) Bytes() []byte {
	return p.ToCompressed()
}

// String returns the string form of the receiver.
func (p *Point) String() string {
	if p.IsZero() {
		return "(0, 1, 0, 1)"
	}
	return fmt.Sprintf("(%s, %s, %s, %s)", p.V.X.String(), p.V.Y.String(), p.V.T.String(), p.V.Z.String())
}

// AsPrimeSubGroupPoint converts to a prime subgroup point if torsion-free.
func (p *Point) AsPrimeSubGroupPoint() (*PrimeSubGroupPoint, error) {
	if !p.IsTorsionFree() {
		return nil, curves.ErrSubGroupMembership.WithStackFrame()
	}

	var pp PrimeSubGroupPoint
	pp.V.Set(&p.V)
	return &pp, nil
}
