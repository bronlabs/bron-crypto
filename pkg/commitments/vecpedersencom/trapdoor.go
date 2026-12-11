package vecpedersencom

import (
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
)

// SampleTrapdoorKey generates a vector Pedersen key of the given length
// together with its trapdoor: it uses the group's canonical generator as g_1,
// samples distinct secret scalars lambda_2, …, lambda_n, mu ∉ {0, 1} and sets
// g_i = g_1^{lambda_i} and h = g_1^{mu}. The returned key embeds the scalars,
// which are secrets that break binding (they enable Equivocate), so the result
// must be handled as secret material. Use Export to obtain the public, binding
// CommitmentKey.
func SampleTrapdoorKey[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](group algebra.PrimeGroup[E, S], length int, prng io.Reader) (*TrapdoorKey[E, S], error) {
	if utils.IsNil(group) || prng == nil {
		return nil, ErrIsNil.WithMessage("group and prng must not be nil")
	}
	if length <= 0 {
		return nil, ErrInvalidArgument.WithMessage("length must be positive")
	}
	sf := algebra.StructureMustBeAs[algebra.PrimeField[S]](group.ScalarStructure())
	seen := make(map[string]struct{}, length)
	sample := func() (S, error) {
		value, err := algebrautils.Random(
			sf, prng,
			func(l S) bool { return !l.IsZero() },
			func(l S) bool { return !l.IsOne() },
			func(l S) bool { _, dup := seen[string(l.Bytes())]; return !dup },
		)
		if err != nil {
			return *new(S), errs.Wrap(err).WithMessage("failed to sample a fresh trapdoor value")
		}
		seen[string(value.Bytes())] = struct{}{}
		return value, nil
	}
	lambdas := make([]S, length-1)
	for i := range lambdas {
		var err error
		if lambdas[i], err = sample(); err != nil {
			return nil, errs.Wrap(err).WithMessage("failed to sample lambda_%d", i+2)
		}
	}
	mu, err := sample()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to sample mu")
	}
	out, err := NewTrapdoorKey(group.Generator(), lambdas, mu)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create vector Pedersen trapdoor key")
	}
	return out, nil
}

// NewTrapdoorKey builds a trapdoor key from the first message generator g_1
// and secret scalars lambda_2, …, lambda_n (one per further message generator;
// empty for n = 1) and mu, deriving g_i = g_1^{lambda_i} and h = g_1^{mu}. It
// rejects a nil or identity g_1 and rejects trapdoor values in {0, 1} or
// repeated values, since those make a generator the identity, g_1 itself, or
// another generator, each of which collapses binding. The scalars are the
// trapdoor and must be kept secret.
func NewTrapdoorKey[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](g1 E, lambdas []S, mu S) (*TrapdoorKey[E, S], error) {
	if utils.IsNil(g1) {
		return nil, ErrIsNil.WithMessage("first generator cannot be nil")
	}
	if g1.IsOpIdentity() {
		return nil, ErrIsIdentity.WithMessage("first generator cannot be the identity element")
	}
	values := make([]S, 0, len(lambdas)+1)
	values = append(values, lambdas...)
	values = append(values, mu)
	seen := make(map[string]struct{}, len(values))
	for i, value := range values {
		if utils.IsNil(value) {
			return nil, ErrIsNil.WithMessage("trapdoor value %d cannot be nil", i)
		}
		if value.IsZero() || value.IsOne() {
			return nil, ErrInvalidArgument.WithMessage("trapdoor value %d cannot be zero or one", i)
		}
		key := string(value.Bytes())
		if _, dup := seen[key]; dup {
			return nil, ErrInvalidArgument.WithMessage("trapdoor values must be distinct (value %d repeats)", i)
		}
		seen[key] = struct{}{}
	}
	gs := make([]E, 0, len(lambdas)+1)
	gs = append(gs, g1)
	for _, lambda := range lambdas {
		gs = append(gs, g1.ScalarOp(lambda))
	}
	return &TrapdoorKey[E, S]{
		CommitmentKey: CommitmentKey[E, S]{gs: gs, h: g1.ScalarOp(mu)},
		lambdas:       slices.Clone(lambdas),
		mu:            mu,
	}, nil
}

// TrapdoorKey is a vector Pedersen commitment key whose discrete-log relations
// lambda_i = log_{g_1}(g_i) and mu = log_{g_1}(h) are KNOWN. The scalars are a
// secret trapdoor: their holder can open any commitment to any vector via
// Equivocate, so the scheme is NOT binding against them (it remains perfectly
// hiding). Share only the public CommitmentKey returned by Export, never the
// TrapdoorKey itself.
type TrapdoorKey[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	CommitmentKey[E, S]

	lambdas []S
	mu      S
}

type trapdoorKeyDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	G1      E   `cbor:"g1"`
	Lambdas []S `cbor:"lambdas"`
	Mu      S   `cbor:"mu"`
}

// exponent returns m_1 + Σ_{i≥2} lambda_i · m_i + mu · r, the discrete
// logarithm of the commitment to message with blinding r relative to g_1.
func (t *TrapdoorKey[E, S]) exponent(message *Message[S], r S) S {
	out := message.m[0].Add(t.mu.Mul(r))
	for i, lambda := range t.lambdas {
		out = out.Add(lambda.Mul(message.m[i+1]))
	}
	return out
}

// CommitWithWitness computes the commitment as g_1^{m_1 + Σ lambda_i · m_i + mu · r},
// which equals Π g_i^{m_i} · h^r because g_i = g_1^{lambda_i} and h = g_1^{mu}.
// It produces the same commitment as the public key with a single scalar
// multiplication.
func (t *TrapdoorKey[E, S]) CommitWithWitness(message *Message[S], witness *Witness[S]) (*Commitment[E, S], error) {
	if message == nil || witness == nil {
		return nil, ErrIsNil.WithMessage("message and witness must not be nil")
	}
	if message.Length() != t.Length() {
		return nil, ErrInvalidArgument.WithMessage("message length %d does not match key length %d", message.Length(), t.Length())
	}
	out, err := NewCommitment(t.gs[0].ScalarOp(t.exponent(message, witness.r)))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create commitment")
	}
	return out, nil
}

// Equivocate uses the trapdoor to find a witness r' that opens the same
// commitment to newMessage: r' = r + mu^{-1} · ((m_1 − m'_1) + Σ lambda_i · (m_i − m'_i)).
// This is precisely why knowing the trapdoor breaks binding. The prng argument
// is unused: when the original witness is uniform, the shifted r' is uniform too.
func (t *TrapdoorKey[E, S]) Equivocate(message *Message[S], witness *Witness[S], newMessage *Message[S], _ io.Reader) (*Witness[S], error) {
	if message == nil || witness == nil || newMessage == nil {
		return nil, ErrIsNil.WithMessage("message, witness, and new message must not be nil")
	}
	if message.Length() != t.Length() || newMessage.Length() != t.Length() {
		return nil, ErrInvalidArgument.WithMessage("message lengths must match key length %d", t.Length())
	}
	muInv, err := t.mu.TryInv()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("trapdoor value mu is not invertible")
	}
	// exponent(message, r) = exponent(newMessage, r') ⇔ mu·(r' − r) = exponent(message, 0) − exponent(newMessage, 0).
	zero := t.mu.Sub(t.mu)
	difference := t.exponent(message, zero).Sub(t.exponent(newMessage, zero))
	out, err := NewWitness(witness.r.Add(muInv.Mul(difference)))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to create new witness")
	}
	return out, nil
}

// Lambdas returns a copy of the secret trapdoor scalars log_{g_1}(g_i) for
// i = 2, …, n. The result is secret: exposing it lets anyone equivocate.
func (t *TrapdoorKey[E, S]) Lambdas() []S {
	return slices.Clone(t.lambdas)
}

// Mu returns the secret trapdoor scalar log_{g_1}(h). The result is secret:
// exposing it lets anyone equivocate and thereby defeats binding.
func (t *TrapdoorKey[E, S]) Mu() S {
	return t.mu
}

// Export returns the public CommitmentKey (generators only), dropping the
// trapdoor so the result can be shared as a binding common reference string.
func (t *TrapdoorKey[E, S]) Export() *CommitmentKey[E, S] {
	return t.Clone()
}

// Equal reports whether two trapdoor keys share the same first generator and
// trapdoor, treating a nil key as equal only to another nil key. The derived
// generators are omitted because they are fully determined by (g_1, lambdas, mu).
func (t *TrapdoorKey[E, S]) Equal(other *TrapdoorKey[E, S]) bool {
	if t == nil || other == nil {
		return t == other
	}
	return t.gs[0].Equal(other.gs[0]) &&
		t.mu.Equal(other.mu) &&
		slices.EqualFunc(t.lambdas, other.lambdas, func(a, b S) bool { return a.Equal(b) })
}

// HashCode combines the first generator and the trapdoor for use as a map key.
func (t *TrapdoorKey[E, S]) HashCode() base.HashCode {
	out := t.gs[0].HashCode().Combine(t.mu.HashCode())
	for _, lambda := range t.lambdas {
		out = out.Combine(lambda.HashCode())
	}
	return out
}

// MarshalCBOR encodes g_1 and the secret trapdoor scalars (the other generators
// are recomputed on decode). The output contains the trapdoor and must be
// protected as secret material.
func (t *TrapdoorKey[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &trapdoorKeyDTO[E, S]{G1: t.gs[0], Lambdas: t.lambdas, Mu: t.mu}
	out, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal trapdoor key to CBOR")
	}
	return out, nil
}

// UnmarshalCBOR decodes a trapdoor key and revalidates it through
// NewTrapdoorKey, recomputing the derived generators. This is a deserialisation
// trust boundary handling secret material.
func (t *TrapdoorKey[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[trapdoorKeyDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal trapdoor key from CBOR")
	}
	tt, err := NewTrapdoorKey(dto.G1, dto.Lambdas, dto.Mu)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid trapdoor key data")
	}
	*t = *tt
	return nil
}
