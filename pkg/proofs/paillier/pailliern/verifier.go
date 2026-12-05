package pailliern

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/numct"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Verifier runs the verifier side of the proof. Round1 samples the
// challenge and Verify checks the roots against it; VerifyNonInteractively
// derives the challenge from a transcript instead.
type Verifier struct {
	publicKey *paillier.PublicKey
	prng      io.Reader

	// round is the index of the next step, starting at 1.
	round     int
	challenge *Challenge
}

// NewVerifier constructs a verifier and checks that N has no prime factor
// below Alpha, which the soundness of the proof needs. prng must be
// cryptographically secure; it supplies the interactive challenge.
func NewVerifier(publicKey *paillier.PublicKey, prng io.Reader) (*Verifier, error) {
	if publicKey == nil {
		return nil, ErrInvalidArgument.WithMessage("public key must not be nil")
	}
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	if err := ValidatePublicKey(publicKey); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid public key")
	}
	return &Verifier{
		publicKey: publicKey,
		prng:      prng,
		round:     1,
		challenge: nil,
	}, nil
}

// Round1 samples and returns the challenge: Repetitions random units modulo N.
func (v *Verifier) Round1() (*Challenge, error) {
	if v.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but verifier expected round %d", v.round)
	}
	challenge, err := sampleChallenge(v.publicKey.Group().N(), v.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample the challenge")
	}
	v.challenge = challenge
	v.round++
	return challenge, nil
}

// Verify checks the proof against the challenge returned by Round1.
func (v *Verifier) Verify(proof *Proof) error {
	if v.round != 2 {
		return ErrRound.WithMessage("running verification but verifier expected round %d", v.round)
	}
	if proof == nil {
		return ErrInvalidArgument.WithMessage("proof must not be nil")
	}
	if err := v.check(v.challenge, proof); err != nil {
		return errs.Wrap(err).WithMessage("proof rejected")
	}
	return nil
}

// VerifyNonInteractively checks a proof produced by ProveNonInteractively
// against the same transcript context. The verifier must be fresh.
func (v *Verifier) VerifyNonInteractively(tape transcripts.Transcript, proof *Proof) error {
	if tape == nil {
		return ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if proof == nil {
		return ErrInvalidArgument.WithMessage("proof must not be nil")
	}
	if v.round != 1 {
		return ErrRound.WithMessage("non-interactive verification requires a fresh verifier")
	}
	bindTranscript(tape, v.publicKey)
	challenge, err := extractChallenge(tape, v.publicKey.Group().N())
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot derive the challenge")
	}
	if err := v.check(challenge, proof); err != nil {
		return errs.Wrap(err).WithMessage("proof rejected")
	}
	v.challenge = challenge
	v.round = 2
	return nil
}

// check verifies that every root lies in (0, N) and that σ_i^N = ρ_i mod N
// for every i (GRSB19, steps 4b and 4c). Step 4a, the small-factor check,
// ran in NewVerifier.
func (v *Verifier) check(challenge *Challenge, proof *Proof) error {
	modulus := v.publicKey.Group().N()
	bases := make([]*numct.Nat, Repetitions)
	powers := make([]*numct.Nat, Repetitions)
	for i, root := range proof.roots {
		if root.IsZero() || !root.Compare(modulus.Nat()).IsLessThan() {
			return ErrVerificationFailed.WithMessage("root %d does not lie in (0, N)", i)
		}
		bases[i] = root.Value()
		powers[i] = numct.NewNat(0)
	}
	modulus.ModulusCT().ModMultiBaseExp(powers, bases, modulus.Value())
	equal := ct.True
	for i, power := range powers {
		equal &= power.Equal(challenge.values[i].Value())
	}
	if equal == ct.False {
		return ErrVerificationFailed.WithMessage("some root is not an N-th root of its challenge value")
	}
	return nil
}
