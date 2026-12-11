package wip

import (
	"encoding/binary"
	"math/bits"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	// Name identifies the Bulletproofs+ zero-knowledge weighted inner product argument.
	Name = "BPPLUS_ZK_WIP"

	// MaxDepth bounds log2 of the vector length accepted by the argument.
	MaxDepth = 32

	// maxExtractionAttempts bounds the rejection sampling loop used when
	// deriving challenges from a transcript. Each attempt fails with
	// probability 1/q, so the bound is never reached in practice.
	maxExtractionAttempts = 128
)

// Parameters holds the public generators of the argument as one vector
// Pedersen commitment key with 2n+1 message generators laid out as
// (g, G_1, …, G_n, H_1, …, H_n) and blinding generator h, so that g, the
// generator carrying the weighted inner product, is the key's first generator
// and therefore the group's canonical generator when the key is extracted.
// The statement P and every prover message are vector Pedersen commitments
// under this key or under keys formed from subsets of its generators. No
// non-trivial discrete-logarithm relation among the generators may be known to
// anyone; soundness relies on it. Derive the key with ExtractParameters or
// establish the relation out of band before using NewParameters.
type Parameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	key *vecpedersencom.CommitmentKey[E, S]
}

type parametersDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Key *vecpedersencom.CommitmentKey[E, S] `cbor:"key"`
}

// NewParameters wraps a vector Pedersen commitment key as argument parameters.
// The key must have 2n+1 message generators with n a power of two. As with the
// commitment key itself, the constructor cannot check that the discrete-log
// relations among the generators are unknown; a key received from an untrusted
// source must not be used unless that was established separately.
func NewParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](key *vecpedersencom.CommitmentKey[E, S]) (*Parameters[E, S], error) {
	if key == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment key must not be nil")
	}
	total := key.Length()
	if total < 3 || total%2 == 0 {
		return nil, ErrInvalidArgument.WithMessage("commitment key must have 2n+1 message generators, got %d", total)
	}
	n := (total - 1) / 2
	if !isPowerOfTwo(n) || depthOf(n) > MaxDepth {
		return nil, ErrInvalidArgument.WithMessage("vector length %d must be a power of two not exceeding 2^%d", n, MaxDepth)
	}
	return &Parameters[E, S]{key: key}, nil
}

// ExtractParameters derives the 2·length+2 generators by hashing transcript
// output into the group (a nothing-up-my-sleeve construction), so no party
// learns a discrete-logarithm relation among them and every party sharing the
// transcript obtains the same parameters. The label domain-separates this
// extraction from other uses of the transcript. length must be a power of two.
func ExtractParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, label string, group algebra.PrimeGroup[E, S], length int) (*Parameters[E, S], error) {
	if length <= 0 || !isPowerOfTwo(length) || depthOf(length) > MaxDepth {
		return nil, ErrInvalidArgument.WithMessage("length must be a power of two not exceeding 2^%d", MaxDepth)
	}
	key, err := vecpedersencom.ExtractCommitmentKey(tape, label, group, 2*length+1)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract commitment key")
	}
	out, err := NewParameters(key)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not assemble extracted parameters")
	}
	return out, nil
}

// Key returns the underlying vector Pedersen commitment key.
func (p *Parameters[E, S]) Key() *vecpedersencom.CommitmentKey[E, S] {
	return p.key
}

// Length returns the vector length n.
func (p *Parameters[E, S]) Length() int {
	return (p.key.Length() - 1) / 2
}

// Depth returns log2(n), the number of reduction rounds of the argument.
func (p *Parameters[E, S]) Depth() int {
	return depthOf(p.Length())
}

// GVector returns a copy of the generator vector G.
func (p *Parameters[E, S]) GVector() []E {
	return p.key.Generators()[1 : p.Length()+1]
}

// HVector returns a copy of the generator vector H.
func (p *Parameters[E, S]) HVector() []E {
	return p.key.Generators()[p.Length()+1:]
}

// G returns the single generator g that carries the weighted inner product,
// the key's first generator.
func (p *Parameters[E, S]) G() E {
	return p.key.Generators()[0]
}

// H returns the blinding generator h.
func (p *Parameters[E, S]) H() E {
	return p.key.H()
}

// Bytes serialises the parameters for transcript binding.
func (p *Parameters[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(p.Length()))
	for _, e := range p.key.Generators() {
		out = sliceutils.AppendLengthPrefixed(out, e.Bytes())
	}
	return sliceutils.AppendLengthPrefixed(out, p.key.H().Bytes())
}

// MarshalCBOR serialises the parameters to CBOR format.
func (p *Parameters[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &parametersDTO[E, S]{Key: p.key}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal parameters to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the parameters. Decoding checks the
// shape of the generators only; see NewParameters for the trust requirement.
func (p *Parameters[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*parametersDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal parameters from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("parameters DTO must not be nil")
	}
	pp, err := NewParameters(dto.Key)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid parameters data")
	}
	*p = *pp
	return nil
}

// Statement is the common input (P, y): the vector Pedersen commitment
// P = G^a H^b g^{a ⊙_y b} h^α under the parameters' key and the non-zero
// weight y defining the weighted inner product a ⊙_y b = Σ a_i y^i b_i.
type Statement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	p *vecpedersencom.Commitment[E, S]
	y S
}

type statementDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	P *vecpedersencom.Commitment[E, S] `cbor:"p"`
	Y S                                `cbor:"y"`
}

// NewStatement constructs a statement; y must be non-zero and P must lie in the prime-order subgroup.
func NewStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](p *vecpedersencom.Commitment[E, S], y S) (*Statement[E, S], error) {
	if p == nil || utils.IsNil(y) {
		return nil, ErrInvalidArgument.WithMessage("P and y must not be nil")
	}
	if err := validateElement(p.Value()); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid P")
	}
	if y.IsZero() {
		return nil, ErrInvalidArgument.WithMessage("y must be non-zero")
	}
	return &Statement[E, S]{p: p, y: y}, nil
}

// P returns the commitment.
func (s *Statement[E, S]) P() *vecpedersencom.Commitment[E, S] {
	return s.p
}

// Y returns the weight.
func (s *Statement[E, S]) Y() S {
	return s.y
}

// Bytes serialises the statement for transcript binding.
func (s *Statement[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, s.p.Value().Bytes())
	return sliceutils.AppendLengthPrefixed(out, s.y.Bytes())
}

// MarshalCBOR serialises the statement to CBOR format.
func (s *Statement[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &statementDTO[E, S]{P: s.p, Y: s.y}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal statement to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the statement.
func (s *Statement[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*statementDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal statement from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("statement DTO must not be nil")
	}
	ss, err := NewStatement(dto.P, dto.Y)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid statement data")
	}
	*s = *ss
	return nil
}

// Witness is the prover's secret opening (a, b, α) of the statement. It is secret material.
type Witness[S algebra.PrimeFieldElement[S]] struct {
	a     []S
	b     []S
	alpha S
}

// NewWitness constructs a witness; a and b must have the same power-of-two length.
func NewWitness[S algebra.PrimeFieldElement[S]](a, b []S, alpha S) (*Witness[S], error) {
	n := len(a)
	if n == 0 || n != len(b) {
		return nil, ErrInvalidArgument.WithMessage("witness vectors must be non-empty and of equal length")
	}
	if !isPowerOfTwo(n) || depthOf(n) > MaxDepth {
		return nil, ErrInvalidArgument.WithMessage("witness vector length must be a power of two not exceeding 2^%d", MaxDepth)
	}
	if utils.IsNil(alpha) {
		return nil, ErrInvalidArgument.WithMessage("alpha must not be nil")
	}
	for i := range n {
		if utils.IsNil(a[i]) || utils.IsNil(b[i]) {
			return nil, ErrInvalidArgument.WithMessage("witness entry %d must not be nil", i)
		}
	}
	return &Witness[S]{
		a:     slices.Clone(a),
		b:     slices.Clone(b),
		alpha: alpha,
	}, nil
}

// Length returns the vector length n.
func (w *Witness[S]) Length() int {
	return len(w.a)
}

// Commit computes the statement commitment P = G^a H^b g^{a ⊙_y b} h^α for the
// given witness and weight, i.e. the vector Pedersen commitment to
// (a ⊙_y b ‖ a ‖ b) with witness α that an honest prover can prove.
func Commit[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], witness *Witness[S], y S) (*vecpedersencom.Commitment[E, S], error) {
	if params == nil || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters and witness must not be nil")
	}
	if utils.IsNil(y) || y.IsZero() {
		return nil, ErrInvalidArgument.WithMessage("y must be a non-zero scalar")
	}
	if witness.Length() != params.Length() {
		return nil, ErrInvalidArgument.WithMessage("witness length %d does not match parameter length %d", witness.Length(), params.Length())
	}
	message, blinding, err := witnessOpening(witness, powers(y, params.Length()))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the commitment opening")
	}
	out, err := params.key.CommitWithWitness(message, blinding)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not compute commitment")
	}
	return out, nil
}

// witnessOpening maps a WIP witness to the vector Pedersen opening of the
// statement: the message (a ⊙_y b ‖ a ‖ b), matching the key layout, and the
// blinding α.
func witnessOpening[S algebra.PrimeFieldElement[S]](witness *Witness[S], yPowers []S) (*vecpedersencom.Message[S], *vecpedersencom.Witness[S], error) {
	message, err := vecpedersencom.NewMessage(slices.Concat([]S{weightedInnerProduct(witness.a, witness.b, yPowers)}, witness.a, witness.b))
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("could not create commitment message")
	}
	blinding, err := vecpedersencom.NewWitness(witness.alpha)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("could not create commitment witness")
	}
	return message, blinding, nil
}

func validateElement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](e E) error {
	if utils.IsNil(e) {
		return ErrInvalidArgument.WithMessage("group element must not be nil")
	}
	if !e.IsTorsionFree() {
		return ErrInvalidArgument.WithMessage("group element must lie in the prime-order subgroup")
	}
	return nil
}

func isPowerOfTwo(n int) bool {
	return n > 0 && n&(n-1) == 0
}

func depthOf(n int) int {
	return bits.TrailingZeros(uint(n))
}
