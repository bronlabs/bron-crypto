package pailliern

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/numct"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// Prover runs the key owner's side of the proof. It holds the secret key and
// the root exponent d = N^(−1) mod φ(N), which are secret material.
//
// The prover is not constant time throughout. The two exponentiations
// modulo p and q that compute each root run in constant time with respect
// to d. Two steps do not: NewProver derives d with a variable-time
// inversion, because φ(N) is even and the constant-time inversion needs an
// odd modulus, and the CRT recombination of each root multiplies secret
// residues with a variable-time modular multiplication. Both patterns are
// shared with Paillier decryption in this repository. A local observer that
// can time the prover learns information about the key's factorisation
// through them.
//
// The proof is honest-verifier zero knowledge only. Round1 answers whatever
// units the verifier sends with their N-th roots, and a Paillier ciphertext
// c = (1+N)^m r^N mod N² reduces modulo N to r^N, so a dishonest verifier
// that sends c mod N learns the nonce r and with it the plaintext m of any
// ciphertext under the key: the interactive prover is a decryption oracle.
// Run it only against a verifier trusted to sample its challenge honestly;
// against anyone else use ProveNonInteractively, whose challenge comes from
// the random oracle and cannot be chosen.
//
// The verifier moves first: Round1 consumes its challenge and returns the
// proof. ProveNonInteractively derives the challenge from a transcript.
type Prover struct {
	secretKey *paillier.SecretKey
	exponent  *numct.Nat

	// round is the index of the next step, starting at 1.
	round int
}

// NewProver constructs a prover for the given key. It checks that the key
// can be proven, i.e. that N has no prime factor below Alpha and that N is
// invertible modulo φ(N); only an honestly generated key satisfies this.
func NewProver(secretKey *paillier.SecretKey) (*Prover, error) {
	if secretKey == nil {
		return nil, ErrInvalidArgument.WithMessage("secret key must not be nil")
	}
	if err := ValidatePublicKey(secretKey.Public()); err != nil {
		return nil, errs.Wrap(err).WithMessage("key cannot be proven")
	}
	crt := secretKey.Group().Arithmetic().CrtModN
	var exponent numct.Nat
	if crt.Phi.ModInv(&exponent, crt.N.Nat()) == ct.False {
		return nil, ErrValidationFailed.WithMessage("N is not invertible modulo φ(N)")
	}
	return &Prover{
		secretKey: secretKey,
		exponent:  &exponent,
		round:     1,
	}, nil
}

// Round1 consumes the verifier's challenge and returns the N-th roots of its
// values. The challenge values must be units below N. The roots of
// adversarially chosen values decrypt ciphertexts under the key (see the
// Prover doc comment), so this must only run against an honest verifier.
func (p *Prover) Round1(challenge *Challenge) (*Proof, error) {
	if p.round != 1 {
		return nil, ErrRound.WithMessage("running round 1 but prover expected round %d", p.round)
	}
	if challenge == nil {
		return nil, ErrInvalidArgument.WithMessage("challenge must not be nil")
	}
	modulus := p.secretKey.Group().N()
	for i, value := range challenge.values {
		if !isUnit(value, modulus) {
			return nil, ErrValidationFailed.WithMessage("challenge value %d is not a unit modulo N", i)
		}
	}
	proof, err := p.roots(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the roots")
	}
	p.round++
	return proof, nil
}

// ProveNonInteractively derives the challenge from tape (Fiat–Shamir) and
// returns the proof. The transcript must already contain whatever context
// the caller wants the proof bound to; the prover appends the parameters and
// the modulus to it. The prover must be fresh.
func (p *Prover) ProveNonInteractively(tape transcripts.Transcript) (*Proof, error) {
	if tape == nil {
		return nil, ErrInvalidArgument.WithMessage("transcript must not be nil")
	}
	if p.round != 1 {
		return nil, ErrRound.WithMessage("non-interactive proving requires a fresh prover")
	}
	bindTranscript(tape, p.secretKey.Public())
	challenge, err := extractChallenge(tape, p.secretKey.Group().N())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive the challenge")
	}
	proof, err := p.roots(challenge)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the roots")
	}
	p.round = 2
	return proof, nil
}

// roots computes σ_i = ρ_i^d mod N for every challenge value. The
// exponentiations modulo p and q are constant time in d; the recombination
// of each root is not, see the Prover doc comment.
func (p *Prover) roots(challenge *Challenge) (*Proof, error) {
	bases := make([]*numct.Nat, Repetitions)
	powers := make([]*numct.Nat, Repetitions)
	for i, value := range challenge.values {
		bases[i] = value.Value()
		powers[i] = numct.NewNat(0)
	}
	p.secretKey.Group().Arithmetic().CrtModN.MultiBaseExp(powers, bases, p.exponent)
	roots := make([]*num.Nat, Repetitions)
	for i, power := range powers {
		root, err := num.N().FromNatCT(power)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot convert root %d", i)
		}
		roots[i] = root
	}
	proof, err := NewProof(roots)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create proof")
	}
	return proof, nil
}
