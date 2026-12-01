package pailliern

import (
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	transcriptLabel = "BRON_CRYPTO_GRSB19_PAILLIER_N-"
	modulusLabel    = "BRON_CRYPTO_GRSB19_PAILLIER_N_MODULUS-"
	challengeLabel  = "BRON_CRYPTO_GRSB19_PAILLIER_N_CHALLENGE-"
)

// bindTranscript domain-separates the transcript with the proof name and
// parameters and absorbs the modulus. The caller puts whatever context the
// proof must be bound to (session identifiers, earlier messages) on the
// transcript beforehand.
func bindTranscript(tape transcripts.Transcript, publicKey *paillier.PublicKey) {
	tape.AppendDomainSeparator(fmt.Sprintf("%s%s-%d-%d", transcriptLabel, Name, AlphaBits, Repetitions))
	tape.AppendBytes(modulusLabel, publicKey.Group().N().BytesBE())
}

// extractChallenge derives the m challenge values from the transcript by
// rejection sampling: for each value it extracts ⌈log2 N / 8⌉ bytes, clears
// the bits above the bit length of N, and keeps the first candidate that is
// a unit below N. Each attempt uses its own label, so prover and verifier
// walk the same sequence. A candidate fails with probability about 1/2 at
// most, so exhausting challengeAttempts has negligible probability for an
// N that passed ValidatePublicKey.
func extractChallenge(tape transcripts.Transcript, modulus *num.NatPlus) (*Challenge, error) {
	bits := modulus.TrueLen()
	size := uint((bits + 7) / 8)
	excess := bits % 8
	values := make([]*num.Nat, Repetitions)
	for i := range values {
		for attempt := range challengeAttempts {
			raw, err := tape.ExtractBytes(fmt.Sprintf("%s%d-%d", challengeLabel, i, attempt), size)
			if err != nil {
				return nil, errs.Wrap(err).WithMessage("cannot extract challenge bytes")
			}
			if excess != 0 {
				raw[0] &= (1 << excess) - 1
			}
			candidate, err := num.N().FromBytesBE(raw)
			if err != nil {
				return nil, errs.Wrap(err).WithMessage("cannot parse challenge bytes")
			}
			if isUnit(candidate, modulus) {
				values[i] = candidate
				break
			}
		}
		if values[i] == nil {
			return nil, ErrValidationFailed.WithMessage("cannot derive a unit modulo N from the transcript")
		}
	}
	challenge, err := NewChallenge(values)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create challenge")
	}
	return challenge, nil
}
