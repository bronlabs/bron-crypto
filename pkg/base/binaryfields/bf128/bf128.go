package bf128

import (
	"encoding"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/blake2b"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/traits"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/cardinal"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
)

const (
	// Name is the human-readable identifier for this field: GF(2^128).
	Name = "F_{2^128}"

	// FieldElementSize is the byte length of a serialised field element (128 bits = 16 bytes).
	FieldElementSize = 16

	// FieldElementLimbs is the number of uint64 limbs used to represent a field element internally.
	FieldElementLimbs = 2
)

var (
	instance = &Field{}

	_ algebra.FieldExtension[*FieldElement]        = (*Field)(nil)
	_ algebra.FiniteField[*FieldElement]           = (*Field)(nil)
	_ algebra.FieldExtensionElement[*FieldElement] = (*FieldElement)(nil)
	_ algebra.FiniteFieldElement[*FieldElement]    = (*FieldElement)(nil)
	_ encoding.BinaryMarshaler                     = (*FieldElement)(nil)
	_ encoding.BinaryUnmarshaler                   = (*FieldElement)(nil)
	_ cbor.Marshaler                               = (*FieldElement)(nil)
	_ cbor.Unmarshaler                             = (*FieldElement)(nil)
)

// Field represents the binary extension field GF(2^128), constructed as
// GF(2)[X] / (X^128 + X^7 + X^2 + X + 1). The irreducible polynomial is
// from Table A.1 of "Guide to Elliptic Curve Cryptography" (Hankerson, Menezes, Vanstone).
//
// The additive group is (GF(2^128), XOR) with identity 0. The multiplicative
// group is (GF(2^128)*, carry-less multiplication) with identity 1 and order 2^128 − 1.
// The field has characteristic 2, so negation and subtraction are both XOR (identical to addition).
//
// The arithmetic is that of impl.Element; this type is the algebra-interface
// view of it through the field traits, as the curve fields are of theirs.
type Field struct {
	traits.FiniteFieldTrait[*impl.Element, *FieldElement, FieldElement]
}

// NewField returns the singleton GF(2^128) field instance.
func NewField() *Field {
	return instance
}

// Random samples a uniformly random field element from the provided PRNG.
func (f *Field) Random(prng io.Reader) (*FieldElement, error) {
	var data [FieldElementSize]byte
	_, err := io.ReadFull(prng, data[:])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to read random bytes")
	}
	return f.FromBytes(data[:])
}

// RandomNonZero samples a uniformly random non-zero field element. It assumes
// the provided reader is a working source of randomness and resamples on the
// negligible chance of drawing zero.
func (f *Field) RandomNonZero(prng io.Reader) (*FieldElement, error) {
	e, err := f.Random(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to generate random element")
	}
	for e.IsZero() {
		e, err = f.Random(prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("failed to generate random element")
		}
	}
	return e, nil
}

// Hash deterministically maps arbitrary data to a field element using BLAKE2b-128.
func (f *Field) Hash(data []byte) (*FieldElement, error) {
	h, err := blake2b.New(FieldElementSize, nil)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create hasher")
	}
	_, err = h.Write(data)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to write to hasher")
	}
	return f.FromBytes(h.Sum(nil))
}

// Name returns the human-readable field identifier "F_{2^128}".
func (*Field) Name() string {
	return Name
}

// Order returns the field order 2^128 as a cardinal.
func (*Field) Order() cardinal.Cardinal {
	orderBig := new(big.Int)
	orderBig.SetBit(orderBig, 128, 1)
	return cardinal.NewFromBig(orderBig)
}

// ElementSize returns the byte length of a serialised field element (16 bytes).
func (*Field) ElementSize() int {
	return FieldElementSize
}

// Characteristic returns the field characteristic 2.
func (*Field) Characteristic() cardinal.Cardinal {
	return cardinal.New(2)
}

// IsDomain reports whether this ring is an integral domain. GF(2^128) is a field,
// so it is trivially a domain.
func (*Field) IsDomain() bool {
	return true
}

// ExtensionDegree returns the degree of the field extension over GF(2), which is 128.
func (*Field) ExtensionDegree() uint {
	return 128
}

// FromComponentsBytes reconstructs a field element from 128 big-endian bit
// components over GF(2). Each of the 128 entries must be a single byte with
// value 0 or 1. Component 0 is the coefficient of X^127 (MSB) and component 127
// is the coefficient of X^0 (LSB).
func (*Field) FromComponentsBytes(data [][]byte) (*FieldElement, error) {
	if len(data) != 128 {
		return nil, ErrInvalidLength.WithMessage("invalid number of components for F2e128 element (is %d, should be 128)", len(data))
	}
	var el FieldElement
	for i := range 128 {
		if len(data[i]) != 1 {
			return nil, ErrInvalidLength.WithMessage("component %d has invalid length %d (should be 1)", i, len(data[i]))
		}
		if data[i][0] > 1 {
			return nil, ErrInvalidLength.WithMessage("component %d has invalid value %d (should be 0 or 1)", i, data[i][0])
		}
		bitPos := 127 - i
		el.V[bitPos/64] |= uint64(data[i][0]) << (bitPos % 64)
	}
	return &el, nil
}

// FromBytes deserialises a field element from exactly 16 big-endian bytes.
func (*Field) FromBytes(buf []byte) (*FieldElement, error) {
	if len(buf) != FieldElementSize {
		return nil, ErrInvalidLength.WithMessage("invalid length of bytes for F2e128 element (is %d, should be %d)", len(buf), FieldElementSize)
	}
	var el FieldElement
	el.V[0] = binary.BigEndian.Uint64(buf[8:16])
	el.V[1] = binary.BigEndian.Uint64(buf[:8])
	return &el, nil
}

// Select returns x if choice is 0, or y if choice is 1, in constant time.
func (*Field) Select(choice uint64, x, y *FieldElement) *FieldElement {
	var z FieldElement
	z.V.Select(ct.Choice(choice), &x.V, &y.V)
	return &z
}

// FieldElement represents an element of GF(2^128): the algebra-interface view
// of impl.Element, which holds the two little-endian limbs (V[0] bits 0–63,
// V[1] bits 64–127, bit i the coefficient of X^i) and the arithmetic. The
// interface methods come from the field traits and allocate their result; the
// serialisation of this package is 16 big-endian bytes, whereas impl.Element
// encodes little-endian.
type FieldElement struct {
	traits.FiniteFieldElementTrait[*impl.Element, impl.Element, *FieldElement, FieldElement]
}

// Structure returns the parent GF(2^128) field.
func (*FieldElement) Structure() algebra.Structure[*FieldElement] {
	return NewField()
}

// String returns a human-readable hexadecimal representation of the element.
func (el *FieldElement) String() string {
	return fmt.Sprintf("F2e128(%016x%016x)", el.V[1], el.V[0])
}

// TryInv computes the multiplicative inverse of el in GF(2^128) as
// el^(2^128 - 2) (Fermat) with the Itoh–Tsujii addition chain of impl: 127
// squarings and 10 multiplications, all branch-free, so inversion runs in
// constant time; only the zero check branches on the operand. Returns an
// error if el is zero.
func (el *FieldElement) TryInv() (*FieldElement, error) {
	if el.IsZero() {
		return nil, ErrDivisionByZero
	}
	var out FieldElement
	out.V.Inv(&el.V)
	return &out, nil
}

// TryDiv computes el / e in GF(2^128) by multiplying el by the inverse of e.
// Returns an error if e is zero.
func (el *FieldElement) TryDiv(e *FieldElement) (*FieldElement, error) {
	eInv, err := e.TryInv()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot invert element")
	}
	return el.Mul(eInv), nil
}

// EuclideanDiv performs Euclidean division in a field: el / rhs with zero remainder.
// Returns an error if rhs is zero.
func (el *FieldElement) EuclideanDiv(rhs *FieldElement) (quot, rem *FieldElement, err error) {
	quot, err = el.TryDiv(rhs)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("division by zero")
	}
	return quot, NewField().Zero(), nil
}

// IsProbablyPrime reports whether el is probably prime as a natural number.
// Field elements are not natural numbers; this always returns false.
func (*FieldElement) IsProbablyPrime() bool {
	return false
}

// ComponentsBytes returns the 128 coefficients of the polynomial representation
// over GF(2) in big-endian order. Each entry is a single byte, either 0 or 1.
// Component 0 is the coefficient of X^127 (MSB) and component 127 is the
// coefficient of X^0 (LSB).
func (el *FieldElement) ComponentsBytes() [][]byte {
	out := make([][]byte, 128)
	for i := range 128 {
		bitPos := 127 - i
		out[i] = []byte{byte(el.V[bitPos/64] >> (bitPos % 64) & 1)}
	}
	return out
}

// Bytes serialises the field element as 16 big-endian bytes.
func (el *FieldElement) Bytes() []byte {
	buf := make([]byte, FieldElementSize)
	binary.BigEndian.PutUint64(buf[:8], el.V[1])
	binary.BigEndian.PutUint64(buf[8:16], el.V[0])
	return buf
}

// Equal reports whether el and rhs represent the same field element, in constant time.
func (el *FieldElement) Equal(rhs *FieldElement) bool {
	if el == nil || rhs == nil {
		return el == rhs
	}
	return el.V.Equal(&rhs.V) == ct.True
}

// MarshalBinary implements encoding.BinaryMarshaler with the 16-byte
// big-endian encoding of Bytes.
func (el *FieldElement) MarshalBinary() ([]byte, error) {
	return el.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler, accepting exactly the
// 16 big-endian bytes of Bytes.
func (el *FieldElement) UnmarshalBinary(data []byte) error {
	decoded, err := NewField().FromBytes(data)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot unmarshal field element")
	}
	*el = *decoded
	return nil
}

type fieldElementDTO struct {
	FieldBytes []byte `cbor:"fieldBytes"`
}

// MarshalCBOR encodes the element as its 16 big-endian bytes.
func (el *FieldElement) MarshalCBOR() ([]byte, error) {
	out, err := serde.MarshalCBOR(&fieldElementDTO{FieldBytes: el.Bytes()})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal field element")
	}
	return out, nil
}

// UnmarshalCBOR decodes the element from its 16 big-endian bytes, rejecting
// any other width. This is a deserialisation trust boundary.
func (el *FieldElement) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*fieldElementDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal field element")
	}
	if err := el.UnmarshalBinary(dto.FieldBytes); err != nil {
		return errs.Wrap(err).WithMessage("cannot deserialise field element")
	}
	return nil
}

var (
	// ErrDivisionByZero is returned when attempting to invert or divide by the zero element.
	ErrDivisionByZero = errs.New("division by zero")

	// ErrInvalidLength is returned when byte slice inputs have incorrect length.
	ErrInvalidLength = errs.New("invalid length")
)
