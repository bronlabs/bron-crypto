package aggrange

import (
	"encoding/binary"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	// Name identifies the Bulletproofs+ aggregated range proof.
	Name = "BPPLUS_AGGREGATED_RANGE"

	// maxExtractionAttempts bounds the rejection sampling loop used when
	// deriving challenges from a transcript. Each attempt fails with
	// probability 1/q, so the bound is never reached in practice.
	maxExtractionAttempts = 128
)

// Parameters are the wip parameters of length τ·m together with the digit
// width τ and the number of committed values m. The committed values live in
// Pedersen commitments under (g, h), the first and the blinding generator of
// the wip key, which ExtractParameters makes the group's canonical generator
// and a hash-derived element.
type Parameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	wip       *wip.Parameters[E, S]
	digitBits int
	count     int
}

type parametersDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	WIP       *wip.Parameters[E, S] `cbor:"wip"`
	DigitBits int                   `cbor:"digitBits"`
	Count     int                   `cbor:"count"`
}

// NewParameters wraps wip parameters of length digitBits·count. digitBits must
// be smaller than the bit length of the group order, so that 2^digitBits − 1 < q.
func NewParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](wipParams *wip.Parameters[E, S], digitBits, count int) (*Parameters[E, S], error) {
	if wipParams == nil {
		return nil, ErrInvalidArgument.WithMessage("wip parameters must not be nil")
	}
	if digitBits < 1 || count < 1 {
		return nil, ErrInvalidArgument.WithMessage("digit width and value count must be positive")
	}
	if digitBits*count != wipParams.Length() {
		return nil, ErrInvalidArgument.WithMessage("digit width %d times value count %d must equal the wip length %d", digitBits, count, wipParams.Length())
	}
	if digitBits >= wipParams.Key().WitnessGroup().BitLen() {
		return nil, ErrInvalidArgument.WithMessage("digit width %d must be smaller than the scalar field bit length", digitBits)
	}
	return &Parameters[E, S]{
		wip:       wipParams,
		digitBits: digitBits,
		count:     count,
	}, nil
}

// ExtractParameters derives parameters for count values of digitBits bits
// each by hashing transcript output into the group; see wip.ExtractParameters.
// digitBits·count must be a power of two.
func ExtractParameters[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, label string, group algebra.PrimeGroup[E, S], digitBits, count int) (*Parameters[E, S], error) {
	if digitBits < 1 || count < 1 {
		return nil, ErrInvalidArgument.WithMessage("digit width and value count must be positive")
	}
	wipParams, err := wip.ExtractParameters(tape, label, group, digitBits*count)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract wip parameters")
	}
	out, err := NewParameters(wipParams, digitBits, count)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not assemble parameters")
	}
	return out, nil
}

// WIP returns the underlying wip parameters.
func (p *Parameters[E, S]) WIP() *wip.Parameters[E, S] {
	return p.wip
}

// DigitBits returns τ, the bit width of every committed value.
func (p *Parameters[E, S]) DigitBits() int {
	return p.digitBits
}

// Count returns m, the number of committed values.
func (p *Parameters[E, S]) Count() int {
	return p.count
}

// Length returns τ·m, the length of the bit vectors.
func (p *Parameters[E, S]) Length() int {
	return p.wip.Length()
}

// DigitCommitmentKey returns the Pedersen key (g, h) under which the committed
// values are expected: the first generator and the blinding generator of the
// wip key.
func (p *Parameters[E, S]) DigitCommitmentKey() (*pedersencom.CommitmentKey[E, S], error) {
	key, err := pedersencom.NewCommitmentKeyUnchecked(p.wip.G(), p.wip.H())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the digit commitment key")
	}
	return key, nil
}

// Bytes serialises the parameters for transcript binding.
func (p *Parameters[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(p.digitBits))
	out = binary.BigEndian.AppendUint64(out, uint64(p.count))
	return sliceutils.AppendLengthPrefixed(out, p.wip.Bytes())
}

// MarshalCBOR serialises the parameters to CBOR format.
func (p *Parameters[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &parametersDTO[E, S]{
		WIP:       p.wip,
		DigitBits: p.digitBits,
		Count:     p.count,
	}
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
	pp, err := NewParameters(dto.WIP, dto.DigitBits, dto.Count)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid parameters data")
	}
	*p = *pp
	return nil
}

// Statement is the common input: the Pedersen commitments P_1, …, P_m whose
// committed values are claimed to lie in [0, 2^τ).
type Statement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	commitments []*pedersencom.Commitment[E, S]
}

type statementDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Commitments []*pedersencom.Commitment[E, S] `cbor:"commitments"`
}

// NewStatement constructs a statement from non-empty commitments in the prime-order subgroup.
func NewStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](commitments []*pedersencom.Commitment[E, S]) (*Statement[E, S], error) {
	if len(commitments) == 0 {
		return nil, ErrInvalidArgument.WithMessage("statement must contain at least one commitment")
	}
	for i, c := range commitments {
		if c == nil {
			return nil, ErrInvalidArgument.WithMessage("commitment %d must not be nil", i)
		}
		if err := validateElement(c.Value()); err != nil {
			return nil, errs.Wrap(err).WithMessage("invalid commitment %d", i)
		}
	}
	return &Statement[E, S]{commitments: slices.Clone(commitments)}, nil
}

// Commitments returns a copy of the commitments.
func (s *Statement[E, S]) Commitments() []*pedersencom.Commitment[E, S] {
	return slices.Clone(s.commitments)
}

// Count returns the number of commitments.
func (s *Statement[E, S]) Count() int {
	return len(s.commitments)
}

// Bytes serialises the statement for transcript binding.
func (s *Statement[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(len(s.commitments)))
	for _, c := range s.commitments {
		out = sliceutils.AppendLengthPrefixed(out, c.Value().Bytes())
	}
	return out
}

// MarshalCBOR serialises the statement to CBOR format.
func (s *Statement[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &statementDTO[E, S]{Commitments: s.commitments}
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
	ss, err := NewStatement(dto.Commitments)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid statement data")
	}
	*s = *ss
	return nil
}

// Witness is the prover's secret opening: the committed values x_j and their
// blindings γ_j. It is secret material.
type Witness[S algebra.PrimeFieldElement[S]] struct {
	values    []S
	blindings []S
}

// NewWitness constructs a witness; values and blindings must have the same
// positive length. The range of the values is checked against the parameters
// by NewProver and Commit.
func NewWitness[S algebra.PrimeFieldElement[S]](values, blindings []S) (*Witness[S], error) {
	if len(values) == 0 || len(values) != len(blindings) {
		return nil, ErrInvalidArgument.WithMessage("values and blindings must be non-empty and of equal length")
	}
	for i := range values {
		if utils.IsNil(values[i]) || utils.IsNil(blindings[i]) {
			return nil, ErrInvalidArgument.WithMessage("witness entry %d must not be nil", i)
		}
	}
	return &Witness[S]{
		values:    slices.Clone(values),
		blindings: slices.Clone(blindings),
	}, nil
}

// Count returns the number of committed values.
func (w *Witness[S]) Count() int {
	return len(w.values)
}

// Commit computes the statement P_j = g^{x_j} h^{γ_j} for an honest witness,
// checking that every value lies in [0, 2^τ).
func Commit[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](params *Parameters[E, S], witness *Witness[S]) (*Statement[E, S], error) {
	if params == nil || witness == nil {
		return nil, ErrInvalidArgument.WithMessage("parameters and witness must not be nil")
	}
	if witness.Count() != params.Count() {
		return nil, ErrInvalidArgument.WithMessage("witness has %d values but the parameters expect %d", witness.Count(), params.Count())
	}
	key, err := params.DigitCommitmentKey()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not form the digit commitment key")
	}
	commitments := make([]*pedersencom.Commitment[E, S], witness.Count())
	for j := range commitments {
		if !fitsInBits(witness.values[j], params.digitBits) {
			return nil, ErrInvalidArgument.WithMessage("value %d does not lie in [0, 2^%d)", j, params.digitBits)
		}
		message, err := pedersencom.NewMessage(witness.values[j])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not form message %d", j)
		}
		blinding, err := pedersencom.NewWitness(witness.blindings[j])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not form blinding %d", j)
		}
		commitments[j], err = key.CommitWithWitness(message, blinding)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("could not commit to value %d", j)
		}
	}
	out, err := NewStatement(commitments)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not assemble statement")
	}
	return out, nil
}

// BitCommitment is the prover's first message A, the vector Pedersen
// commitment to the bit decomposition of the values and its complement.
type BitCommitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	a E
}

type bitCommitmentDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	A E `cbor:"a"`
}

// NewBitCommitment constructs and validates the first prover message.
func NewBitCommitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](a E) (*BitCommitment[E, S], error) {
	if err := validateElement(a); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid A")
	}
	return &BitCommitment[E, S]{a: a}, nil
}

// A returns the commitment.
func (m *BitCommitment[E, S]) A() E {
	return m.a
}

// Bytes serialises the message for transcript binding.
func (m *BitCommitment[E, S]) Bytes() []byte {
	return sliceutils.AppendLengthPrefixed([]byte{}, m.a.Bytes())
}

// MarshalCBOR serialises the message to CBOR format.
func (m *BitCommitment[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &bitCommitmentDTO[E, S]{A: m.a}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal bit commitment to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *BitCommitment[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*bitCommitmentDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal bit commitment from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("bit commitment DTO must not be nil")
	}
	mm, err := NewBitCommitment[E, S](dto.A)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid bit commitment data")
	}
	*m = *mm
	return nil
}

// Challenge is the verifier's challenge (y, z) to the bit commitment.
type Challenge[S algebra.PrimeFieldElement[S]] struct {
	y S
	z S
}

type challengeDTO[S algebra.PrimeFieldElement[S]] struct {
	Y S `cbor:"y"`
	Z S `cbor:"z"`
}

// NewChallenge constructs a challenge; both scalars must be non-zero.
func NewChallenge[S algebra.PrimeFieldElement[S]](y, z S) (*Challenge[S], error) {
	if utils.IsNil(y) || utils.IsNil(z) {
		return nil, ErrInvalidArgument.WithMessage("challenge scalars must not be nil")
	}
	if y.IsZero() || z.IsZero() {
		return nil, ErrInvalidArgument.WithMessage("challenge scalars must be non-zero")
	}
	return &Challenge[S]{y: y, z: z}, nil
}

// Y returns the weight challenge.
func (c *Challenge[S]) Y() S {
	return c.y
}

// Z returns the aggregation challenge.
func (c *Challenge[S]) Z() S {
	return c.z
}

// Bytes serialises the challenge.
func (c *Challenge[S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, c.y.Bytes())
	return sliceutils.AppendLengthPrefixed(out, c.z.Bytes())
}

// MarshalCBOR serialises the challenge to CBOR format.
func (c *Challenge[S]) MarshalCBOR() ([]byte, error) {
	dto := &challengeDTO[S]{Y: c.y, Z: c.z}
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
	cc, err := NewChallenge(dto.Y, dto.Z)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge data")
	}
	*c = *cc
	return nil
}

// Proof is the non-interactive argument: the bit commitment A followed by the
// inner wip proof. The challenges are recomputed from the transcript.
type Proof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	a     *BitCommitment[E, S]
	inner *wip.Proof[E, S]
}

type proofDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	A     *BitCommitment[E, S] `cbor:"a"`
	Inner *wip.Proof[E, S]     `cbor:"inner"`
}

// NewProof assembles and validates a non-interactive proof.
func NewProof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](a *BitCommitment[E, S], inner *wip.Proof[E, S]) (*Proof[E, S], error) {
	if a == nil || inner == nil {
		return nil, ErrInvalidArgument.WithMessage("bit commitment and inner proof must not be nil")
	}
	return &Proof[E, S]{a: a, inner: inner}, nil
}

// BitCommitment returns the first prover message.
func (p *Proof[E, S]) BitCommitment() *BitCommitment[E, S] {
	return p.a
}

// Inner returns the wip proof.
func (p *Proof[E, S]) Inner() *wip.Proof[E, S] {
	return p.inner
}

// Bytes serialises the proof.
func (p *Proof[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, p.a.Bytes())
	return sliceutils.AppendLengthPrefixed(out, p.inner.Bytes())
}

// MarshalCBOR serialises the proof to CBOR format.
func (p *Proof[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &proofDTO[E, S]{A: p.a, Inner: p.inner}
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
	pp, err := NewProof(dto.A, dto.Inner)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid proof data")
	}
	*p = *pp
	return nil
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
