package pailliern

import (
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
)

// validateValues checks that a message carries Repetitions non-nil integers.
func validateValues(what string, values []*num.Nat) error {
	if len(values) != Repetitions {
		return ErrInvalidArgument.WithMessage("expected %d %s, got %d", Repetitions, what, len(values))
	}
	if slices.Contains(values, nil) {
		return ErrInvalidArgument.WithMessage("%s must not be nil", what)
	}
	return nil
}

// Challenge is the verifier's message: Repetitions values ρ_i, each a unit
// modulo N. Membership is checked where N is known, by Prover.Round1.
type Challenge struct {
	values []*num.Nat
}

type challengeDTO struct {
	Values []*num.Nat `cbor:"values"`
}

// NewChallenge wraps the challenge values.
func NewChallenge(values []*num.Nat) (*Challenge, error) {
	if err := validateValues("challenge values", values); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid challenge")
	}
	return &Challenge{values: slices.Clone(values)}, nil
}

// Values returns ρ_1, …, ρ_m.
func (c *Challenge) Values() []*num.Nat {
	return c.values
}

// MarshalCBOR serialises the challenge to CBOR format.
func (c *Challenge) MarshalCBOR() ([]byte, error) {
	data, err := serde.MarshalCBOR(&challengeDTO{Values: c.values})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal challenge to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the challenge.
func (c *Challenge) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*challengeDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal challenge from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("challenge DTO must not be nil")
	}
	cc, err := NewChallenge(dto.Values)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid challenge data")
	}
	*c = *cc
	return nil
}

// Proof is the prover's only message and the whole proof: the N-th roots
// σ_1, …, σ_m of the challenge values. The verifier checks that each lies
// in (0, N).
type Proof struct {
	roots []*num.Nat
}

type proofDTO struct {
	Roots []*num.Nat `cbor:"roots"`
}

// NewProof wraps the roots.
func NewProof(roots []*num.Nat) (*Proof, error) {
	if err := validateValues("roots", roots); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid proof")
	}
	return &Proof{roots: slices.Clone(roots)}, nil
}

// Roots returns σ_1, …, σ_m.
func (p *Proof) Roots() []*num.Nat {
	return p.roots
}

// Bytes serialises the proof.
func (p *Proof) Bytes() []byte {
	out := []byte{}
	for _, root := range p.roots {
		out = sliceutils.AppendLengthPrefixed(out, root.BytesBE())
	}
	return out
}

// MarshalCBOR serialises the proof to CBOR format.
func (p *Proof) MarshalCBOR() ([]byte, error) {
	data, err := serde.MarshalCBOR(&proofDTO{Roots: p.roots})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal proof to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the proof.
func (p *Proof) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*proofDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal proof from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("proof DTO must not be nil")
	}
	pp, err := NewProof(dto.Roots)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid proof data")
	}
	*p = *pp
	return nil
}
