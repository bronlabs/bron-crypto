package vecpedersencom

import (
	"fmt"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
	"github.com/bronlabs/bron-crypto/pkg/commitments"
	"github.com/bronlabs/bron-crypto/pkg/commitments/internal"
	ts "github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// maxExtractionAttempts bounds the rejection sampling loop used when deriving
// generators from a transcript. Each attempt fails with probability close to
// 1/q, so the bound is never reached in practice.
const maxExtractionAttempts = 128

// SampleCommitmentKey builds a commitment key of the given length whose first
// message generator g_1 is the group's canonical generator and whose remaining
// n generators are uniformly random group elements drawn from prng. Because
// every random generator is sampled directly, not as a power of another, the
// caller never learns a discrete-log relation among them; this unknown relation
// is exactly what makes the key binding. The sampling rejects the identity and
// repeated elements.
func SampleCommitmentKey[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](group algebra.PrimeGroup[E, S], length int, prng io.Reader) (*CommitmentKey[E, S], error) {
	if utils.IsNil(group) || prng == nil {
		return nil, ErrIsNil.WithMessage("group and prng must not be nil")
	}
	if length <= 0 {
		return nil, ErrInvalidArgument.WithMessage("length must be positive")
	}
	g1 := group.Generator()
	seen := map[string]struct{}{string(g1.Bytes()): {}}
	fresh := func(e E) bool {
		if e.IsOpIdentity() {
			return false
		}
		_, dup := seen[string(e.Bytes())]
		return !dup
	}
	sample := func() (E, error) {
		e, err := algebrautils.Random(group, prng, fresh)
		if err != nil {
			return *new(E), errs.Wrap(err).WithMessage("failed to sample a fresh generator")
		}
		seen[string(e.Bytes())] = struct{}{}
		return e, nil
	}
	gs := make([]E, length)
	gs[0] = g1
	for i := 1; i < length; i++ {
		var err error
		if gs[i], err = sample(); err != nil {
			return nil, errs.Wrap(err).WithMessage("failed to sample generator %d", i)
		}
	}
	h, err := sample()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to sample blinding generator")
	}
	return NewCommitmentKeyUnchecked(gs, h)
}

// ExtractCommitmentKey builds a commitment key whose first message generator
// g_1 is the group's canonical generator and whose remaining n generators are
// derived by hashing transcript output into the group (a nothing-up-my-sleeve
// construction), so no party learns a discrete-log relation among them and
// every party sharing the transcript obtains the same key. The label
// domain-separates this extraction from other uses of the transcript.
func ExtractCommitmentKey[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](transcript ts.Transcript, label string, group algebra.PrimeGroup[E, S], length int) (*CommitmentKey[E, S], error) {
	if transcript == nil {
		return nil, ErrIsNil.WithMessage("transcript cannot be nil")
	}
	if utils.IsNil(group) {
		return nil, ErrIsNil.WithMessage("group cannot be nil")
	}
	if label == "" {
		return nil, ErrInvalidArgument.WithMessage("label cannot be empty")
	}
	if length <= 0 {
		return nil, ErrInvalidArgument.WithMessage("length must be positive")
	}
	gs := make([]E, length)
	gs[0] = group.Generator()
	for i := 1; i < length; i++ {
		var err error
		if gs[i], err = extractGenerator(transcript, fmt.Sprintf("%s-g-%d", label, i), group); err != nil {
			return nil, errs.Wrap(err).WithMessage("failed to extract generator %d", i)
		}
	}
	h, err := extractGenerator(transcript, label+"-h", group)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to extract blinding generator")
	}
	out, err := NewCommitmentKeyUnchecked(gs, h)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create vector Pedersen commitment key")
	}
	return out, nil
}

func extractGenerator[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](transcript ts.Transcript, label string, group algebra.PrimeGroup[E, S]) (E, error) {
	for attempt := range maxExtractionAttempts {
		candidate, err := ts.Extract(transcript, fmt.Sprintf("%s-%d", label, attempt), group)
		if err != nil {
			return *new(E), errs.Wrap(err).WithMessage("could not hash transcript output into the group")
		}
		if !candidate.IsOpIdentity() && candidate.IsTorsionFree() {
			return candidate, nil
		}
	}
	return *new(E), ErrInvalidArgument.WithMessage("could not derive a valid generator")
}

// NewCommitmentKeyUnchecked assembles a commitment key from explicit generators
// (g_1, …, g_n) and h. It rejects nil, identity, and repeated generators, but,
// as the name warns, it CANNOT verify the security-critical precondition that
// no discrete-log relation among the generators is known. Use it only when that
// relation has been established out of band. A key obtained from an untrusted
// source, including one decoded from CBOR, must not be accepted as a binding
// common reference string.
func NewCommitmentKeyUnchecked[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](gs []E, h E) (*CommitmentKey[E, S], error) {
	if len(gs) == 0 {
		return nil, ErrInvalidArgument.WithMessage("generator vector must not be empty")
	}
	if utils.IsNil(h) {
		return nil, ErrIsNil.WithMessage("blinding generator must not be nil")
	}
	if h.IsOpIdentity() {
		return nil, ErrIsIdentity.WithMessage("blinding generator must not be the identity element")
	}
	structureName := h.Structure().Name()
	seen := map[string]struct{}{string(h.Bytes()): {}}
	for i, g := range gs {
		if utils.IsNil(g) {
			return nil, ErrIsNil.WithMessage("generator %d must not be nil", i)
		}
		if g.IsOpIdentity() {
			return nil, ErrIsIdentity.WithMessage("generator %d must not be the identity element", i)
		}
		if g.Structure().Name() != structureName {
			return nil, ErrInvalidArgument.WithMessage("generator %d belongs to a different group", i)
		}
		key := string(g.Bytes())
		if _, dup := seen[key]; dup {
			return nil, ErrInvalidArgument.WithMessage("generators must be distinct (generator %d repeats)", i)
		}
		seen[key] = struct{}{}
	}
	return &CommitmentKey[E, S]{gs: slices.Clone(gs), h: h}, nil
}

// CommitmentKey is a vector Pedersen common reference string: generators
// g_1, …, g_n for the message coordinates and h for the blinding term, all in
// the same prime-order group, with no known discrete-log relation among them.
// Keys built by SampleCommitmentKey and ExtractCommitmentKey use the group's
// canonical generator as g_1. Under the unknown-relation precondition the
// scheme is perfectly hiding and computationally binding (discrete-log
// assumption). The key holds no secret and may be published; the trapdoor
// variant is TrapdoorKey.
type CommitmentKey[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	gs []E
	h  E
}

type commitmentKeyDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Gs []E `cbor:"gs"`
	H  E   `cbor:"h"`
}

// Length returns the number n of message coordinates the key commits to.
func (k *CommitmentKey[E, S]) Length() int {
	return len(k.gs)
}

// Generators returns a copy of the message generators (g_1, …, g_n); g_1 is
// conventionally the group's canonical generator.
func (k *CommitmentKey[E, S]) Generators() []E {
	return slices.Clone(k.gs)
}

// H returns the blinding generator h.
func (k *CommitmentKey[E, S]) H() E {
	return k.h
}

// Fold returns the halved key used by inner-product arguments. It views the
// key as (g_1, V, W; h) with V and W consecutive vectors of equal even length
// m and returns (g_1, V', W'; h) of length m+1, where for i < m/2
//
//	V'_i = V_i^{v_0} · V_{i+m/2}^{v_1},   W'_i = W_i^{w_0} · W_{i+m/2}^{w_1}.
//
// The first generator and the blinding generator are kept. The scalars must be
// non-zero; in an argument they are derived from the verifier's challenge, and
// a commitment under the folded key to a folded message is a commitment under
// the original key to the correspondingly expanded message.
func (k *CommitmentKey[E, S]) Fold(v, w [2]S) (*CommitmentKey[E, S], error) {
	tail := len(k.gs) - 1
	if tail < 4 || tail%4 != 0 {
		return nil, ErrInvalidArgument.WithMessage("key must have 2m+1 message generators with m even and positive, got %d", len(k.gs))
	}
	for i, scalar := range []S{v[0], v[1], w[0], w[1]} {
		if utils.IsNil(scalar) {
			return nil, ErrIsNil.WithMessage("fold scalar %d must not be nil", i)
		}
		if scalar.IsZero() {
			return nil, ErrInvalidArgument.WithMessage("fold scalar %d must be non-zero", i)
		}
	}
	m := tail / 2
	half := m / 2
	vs := k.gs[1 : 1+m]
	ws := k.gs[1+m:]
	gs := make([]E, 0, 1+m)
	gs = append(gs, k.gs[0])
	for i := range half {
		gs = append(gs, vs[i].ScalarOp(v[0]).Op(vs[half+i].ScalarOp(v[1])))
	}
	for i := range half {
		gs = append(gs, ws[i].ScalarOp(w[0]).Op(ws[half+i].ScalarOp(w[1])))
	}
	out, err := NewCommitmentKeyUnchecked(gs, k.h)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("folded generators do not form a valid key")
	}
	return out, nil
}

// SampleWitness draws fresh, uniform randomness r from the scalar field. Hiding
// depends on r being uniform and secret, so prng must be a cryptographically
// secure source.
func (k *CommitmentKey[E, S]) SampleWitness(prng io.Reader) (*Witness[S], error) {
	if prng == nil {
		return nil, ErrIsNil.WithMessage("prng must not be nil")
	}
	r, err := k.WitnessGroup().Random(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to generate random witness")
	}
	return &Witness[S]{r: r}, nil
}

// CommitWithWitness deterministically computes C = Π g_i^{m_i} · h^{witness}
// as one multi-scalar multiplication. The message length must equal Length().
func (k *CommitmentKey[E, S]) CommitWithWitness(message *Message[S], witness *Witness[S]) (*Commitment[E, S], error) {
	if message == nil || witness == nil {
		return nil, ErrIsNil.WithMessage("message and witness must not be nil")
	}
	if message.Length() != k.Length() {
		return nil, ErrInvalidArgument.WithMessage("message length %d does not match key length %d", message.Length(), k.Length())
	}
	scalars := make([]S, 0, k.Length()+1)
	scalars = append(scalars, message.m...)
	scalars = append(scalars, witness.r)
	points := make([]E, 0, k.Length()+1)
	points = append(points, k.gs...)
	points = append(points, k.h)
	value, err := multiScalarOp(k.CommitmentGroup(), scalars, points)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to compute commitment")
	}
	out, err := NewCommitment(value)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create commitment")
	}
	return out, nil
}

// Type returns the scheme identifier Name.
func (*CommitmentKey[E, S]) Type() commitments.Name {
	return Name
}

// Open verifies that (message, witness) opens commitment, returning
// commitments.ErrVerificationFailed otherwise. Binding guarantees no second
// opening exists without knowledge of a discrete-log relation among the
// generators.
func (k *CommitmentKey[E, S]) Open(commitment *Commitment[E, S], message *Message[S], witness *Witness[S]) error {
	if err := internal.GenericOpen(k, commitment, message, witness); err != nil {
		return errs.Wrap(err).WithMessage("could not open commitment")
	}
	return nil
}

// WitnessOp adds witnesses in the scalar field; the result opens the
// CommitmentOp of the corresponding commitments.
func (k *CommitmentKey[E, S]) WitnessOp(first, second *Witness[S], rest ...*Witness[S]) (*Witness[S], error) {
	out, err := algebrautils.Op(NewWitness, k.WitnessGroup(), first, second, rest...)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to combine witnesses")
	}
	return out, nil
}

// WitnessOpInv negates a witness in the scalar field, matching CommitmentOpInv.
func (*CommitmentKey[E, S]) WitnessOpInv(w *Witness[S]) (*Witness[S], error) {
	if w == nil {
		return nil, ErrIsNil.WithMessage("witness must not be nil")
	}
	out, err := NewWitness(w.r.OpInv())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new witness")
	}
	return out, nil
}

// WitnessScalarOp multiplies a witness by a scalar, matching CommitmentScalarOp.
func (*CommitmentKey[E, S]) WitnessScalarOp(w *Witness[S], scalar S) (*Witness[S], error) {
	if w == nil {
		return nil, ErrIsNil.WithMessage("witness must not be nil")
	}
	if utils.IsNil(scalar) {
		return nil, ErrIsNil.WithMessage("scalar must not be nil")
	}
	out, err := NewWitness(w.r.Mul(scalar))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new witness")
	}
	return out, nil
}

// MessageOp adds committed vectors component-wise; by the homomorphism a
// commitment to the sum equals the CommitmentOp of the individual commitments.
// All messages must have the key's length.
func (k *CommitmentKey[E, S]) MessageOp(first, second *Message[S], rest ...*Message[S]) (*Message[S], error) {
	if first == nil || second == nil {
		return nil, ErrIsNil.WithMessage("first and second messages must not be nil")
	}
	if len(first.m) != k.Length() {
		return nil, ErrInvalidArgument.WithMessage("message length %d does not match key length %d", len(first.m), k.Length())
	}
	acc := slices.Clone(first.m)
	for i, m := range append([]*Message[S]{second}, rest...) {
		if m == nil {
			return nil, ErrIsNil.WithMessage("message %d must not be nil", i+1)
		}
		if len(m.m) != k.Length() {
			return nil, ErrInvalidArgument.WithMessage("message length %d does not match key length %d", len(m.m), k.Length())
		}
		for j := range acc {
			acc[j] = acc[j].Add(m.m[j])
		}
	}
	return &Message[S]{m: acc}, nil
}

// MessageOpInv negates a committed vector, matching CommitmentOpInv on its
// commitment.
func (*CommitmentKey[E, S]) MessageOpInv(m *Message[S]) (*Message[S], error) {
	if m == nil {
		return nil, ErrIsNil.WithMessage("message must not be nil")
	}
	out := make([]S, len(m.m))
	for i, x := range m.m {
		out[i] = x.OpInv()
	}
	return &Message[S]{m: out}, nil
}

// MessageScalarOp multiplies every coordinate of a committed vector by a scalar,
// matching CommitmentScalarOp on its commitment.
func (*CommitmentKey[E, S]) MessageScalarOp(m *Message[S], scalar S) (*Message[S], error) {
	if m == nil {
		return nil, ErrIsNil.WithMessage("message must not be nil")
	}
	if utils.IsNil(scalar) {
		return nil, ErrIsNil.WithMessage("scalar must not be nil")
	}
	out := make([]S, len(m.m))
	for i, x := range m.m {
		out[i] = x.Mul(scalar)
	}
	return &Message[S]{m: out}, nil
}

// CommitmentOp combines commitments with the group operation (C1 · C2). By the
// additive homomorphism the result is a commitment to the sum of the vectors
// under the sum of the witnesses.
func (k *CommitmentKey[E, S]) CommitmentOp(first, second *Commitment[E, S], rest ...*Commitment[E, S]) (*Commitment[E, S], error) {
	out, err := algebrautils.Op(NewCommitment, k.CommitmentGroup(), first, second, rest...)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to combine commitments")
	}
	return out, nil
}

// CommitmentOpInv returns the group inverse of a commitment, i.e. a commitment
// to the negated vector under the negated witness.
func (*CommitmentKey[E, S]) CommitmentOpInv(c *Commitment[E, S]) (*Commitment[E, S], error) {
	if c == nil {
		return nil, ErrIsNil.WithMessage("commitment must not be nil")
	}
	out, err := NewCommitment(c.v.OpInv())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new commitment")
	}
	return out, nil
}

// CommitmentScalarOp raises a commitment to a scalar, scaling both the
// committed vector and its witness by that scalar.
func (*CommitmentKey[E, S]) CommitmentScalarOp(c *Commitment[E, S], scalar S) (*Commitment[E, S], error) {
	if c == nil {
		return nil, ErrIsNil.WithMessage("commitment must not be nil")
	}
	if utils.IsNil(scalar) {
		return nil, ErrIsNil.WithMessage("scalar must not be nil")
	}
	out, err := NewCommitment(c.v.ScalarOp(scalar))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new commitment")
	}
	return out, nil
}

// ReRandomise blinds a commitment by multiplying in h^{witnessShift}, producing a
// fresh-looking commitment to the SAME vector with witness r + witnessShift.
func (k *CommitmentKey[E, S]) ReRandomise(c *Commitment[E, S], witnessShift *Witness[S]) (*Commitment[E, S], error) {
	if c == nil || witnessShift == nil {
		return nil, ErrIsNil.WithMessage("commitment and witness shift must not be nil")
	}
	out, err := NewCommitment(c.v.Op(k.h.ScalarOp(witnessShift.r)))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new commitment")
	}
	return out, nil
}

// Shift multiplies a commitment by Π g_i^{message_i}, producing a commitment to
// the shifted vector m + message under the SAME witness.
func (k *CommitmentKey[E, S]) Shift(c *Commitment[E, S], message *Message[S]) (*Commitment[E, S], error) {
	if c == nil || message == nil {
		return nil, ErrIsNil.WithMessage("commitment and message must not be nil")
	}
	if message.Length() != k.Length() {
		return nil, ErrInvalidArgument.WithMessage("message length %d does not match key length %d", message.Length(), k.Length())
	}
	shift, err := multiScalarOp(k.CommitmentGroup(), message.m, k.gs)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to compute shift")
	}
	out, err := NewCommitment(c.v.Op(shift))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new commitment")
	}
	return out, nil
}

// WitnessGroup returns the scalar field from which witnesses are sampled and in
// which message coordinates live.
func (k *CommitmentKey[E, S]) WitnessGroup() algebra.PrimeField[S] {
	return algebra.StructureMustBeAs[algebra.PrimeField[S]](k.CommitmentGroup().ScalarStructure())
}

// CommitmentGroup returns the prime-order group in which commitments live.
func (k *CommitmentKey[E, S]) CommitmentGroup() algebra.PrimeGroup[E, S] {
	return algebra.StructureMustBeAs[algebra.PrimeGroup[E, S]](k.h.Structure())
}

// Equal reports whether two keys have the same generators, treating a nil key as
// equal only to another nil key.
func (k *CommitmentKey[E, S]) Equal(other *CommitmentKey[E, S]) bool {
	if k == nil || other == nil {
		return k == other
	}
	return k.h.Equal(other.h) && slices.EqualFunc(k.gs, other.gs, func(a, b E) bool { return a.Equal(b) })
}

// HashCode combines the generators' hash codes for use as a map key.
func (k *CommitmentKey[E, S]) HashCode() base.HashCode {
	out := k.h.HashCode()
	for _, g := range k.gs {
		out = out.Combine(g.HashCode())
	}
	return out
}

// Clone returns a deep copy of the key with independently cloned generators.
func (k *CommitmentKey[E, S]) Clone() *CommitmentKey[E, S] {
	gs := make([]E, len(k.gs))
	for i, g := range k.gs {
		gs[i] = g.Clone()
	}
	return &CommitmentKey[E, S]{gs: gs, h: k.h.Clone()}
}

// MarshalCBOR encodes the generators.
func (k *CommitmentKey[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &commitmentKeyDTO[E, S]{Gs: k.gs, H: k.h}
	out, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal commitment key to CBOR")
	}
	return out, nil
}

// UnmarshalCBOR decodes a commitment key and revalidates it through
// NewCommitmentKeyUnchecked. Because that constructor cannot establish that the
// discrete-log relations are unknown, a key decoded from an untrusted source
// MUST NOT be treated as a binding common reference string.
func (k *CommitmentKey[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[commitmentKeyDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal commitment key from CBOR")
	}
	kk, err := NewCommitmentKeyUnchecked(dto.Gs, dto.H)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid commitment key")
	}
	*k = *kk
	return nil
}
