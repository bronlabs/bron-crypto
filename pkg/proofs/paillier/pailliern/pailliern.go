package pailliern

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/nt"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
)

const (
	// Name identifies the proof.
	Name = "GRSB19_PAILLIER_N"
	// AlphaBits is log2 α. The verifier rejects any N with a prime factor
	// below Alpha = 2^AlphaBits (GRSB19, step 4a), which bounds the fraction
	// of N-th residues modulo an invalid N by 1/α. It equals the ℓ of the
	// Lindell–Segev predicate valid_ℓ(N), so one small-factor check serves
	// this proof and their arguments alike.
	AlphaBits = 16
	// Alpha is α.
	Alpha = 1 << AlphaBits
	// Repetitions is m = ⌈κc / log2 α⌉, the number of N-th roots in a proof,
	// giving soundness error α^(−m) ≤ 2^(−κc). The computational parameter
	// is used so that the Fiat–Shamir variant is sound; the interactive
	// variant uses the same m.
	Repetitions = (base.ComputationalSecurityBits + AlphaBits - 1) / AlphaBits
	// challengeAttempts bounds the rejection sampling of each challenge value.
	challengeAttempts = 128
)

// ValidatePublicKey checks the verifier-side condition on the modulus: no
// prime below Alpha divides N. Together with the N-th roots this implies
// gcd(N, φ(N)) = 1. The running time depends on N, which is public.
func ValidatePublicKey(publicKey *paillier.PublicKey) error {
	if publicKey == nil {
		return ErrInvalidArgument.WithMessage("public key must not be nil")
	}
	if nt.HasPrimeFactorBelow(publicKey.Group().N(), Alpha) {
		return ErrValidationFailed.WithMessage("Paillier modulus has a prime factor below 2^%d", AlphaBits)
	}
	return nil
}

// isUnit reports whether 0 < value < N and gcd(value, N) = 1.
func isUnit(value *num.Nat, modulus *num.NatPlus) bool {
	return value.Compare(modulus.Nat()).IsLessThan() && value.Value().Coprime(modulus.Value()) == ct.True
}

// sampleChallenge draws Repetitions uniformly random units modulo N.
func sampleChallenge(modulus *num.NatPlus, prng io.Reader) (*Challenge, error) {
	values := make([]*num.Nat, Repetitions)
	for i := range values {
		for range challengeAttempts {
			candidate, err := num.N().Random(num.N().One(), modulus.Nat(), prng)
			if err != nil {
				return nil, errs.Wrap(err).WithMessage("cannot sample challenge value")
			}
			if isUnit(candidate, modulus) {
				values[i] = candidate
				break
			}
		}
		if values[i] == nil {
			return nil, ErrValidationFailed.WithMessage("cannot find a unit modulo N")
		}
	}
	challenge, err := NewChallenge(values)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create challenge")
	}
	return challenge, nil
}
