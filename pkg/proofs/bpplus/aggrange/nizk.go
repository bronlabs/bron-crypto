package aggrange

import (
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	transcriptLabel    = "BRON_CRYPTO_BPPLUS_AGGRANGE-"
	parametersLabel    = "BRON_CRYPTO_BPPLUS_AGGRANGE_PARAMETERS-"
	statementLabel     = "BRON_CRYPTO_BPPLUS_AGGRANGE_STATEMENT-"
	bitCommitmentLabel = "BRON_CRYPTO_BPPLUS_AGGRANGE_BIT_COMMITMENT-"
	challengeYLabel    = "BRON_CRYPTO_BPPLUS_AGGRANGE_CHALLENGE_Y-"
	challengeZLabel    = "BRON_CRYPTO_BPPLUS_AGGRANGE_CHALLENGE_Z-"
)

// bindTranscript domain-separates the transcript and absorbs the public
// parameters and the statement. Both parties call it before absorbing the
// bit commitment; the inner wip proof then binds its own instance.
func bindTranscript[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, params *Parameters[E, S], statement *Statement[E, S]) {
	tape.AppendDomainSeparator(fmt.Sprintf("%s%s-%d-%d", transcriptLabel, Name, params.digitBits, params.count))
	tape.AppendBytes(parametersLabel, params.Bytes())
	tape.AppendBytes(statementLabel, statement.Bytes())
}

// extractChallenge derives the challenge (y, z) from the transcript, with both
// scalars non-zero. Extraction ratchets the transcript, so the rejection
// loops are deterministic for both parties.
func extractChallenge[S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, field algebra.PrimeField[S]) (*Challenge[S], error) {
	y, err := extractNonZero(tape, challengeYLabel, field)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive y")
	}
	z, err := extractNonZero(tape, challengeZLabel, field)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive z")
	}
	out, err := NewChallenge(y, z)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form challenge")
	}
	return out, nil
}

func extractNonZero[S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, label string, field algebra.PrimeField[S]) (S, error) {
	for range maxExtractionAttempts {
		e, err := transcripts.Extract(tape, label, field)
		if err != nil {
			return *new(S), errs.Wrap(err).WithMessage("could not extract scalar from transcript")
		}
		if !e.IsZero() {
			return e, nil
		}
	}
	return *new(S), ErrFailed.WithMessage("could not derive a non-zero challenge")
}

// validateChallenge checks that a challenge consists of non-zero elements of
// the argument's scalar field.
func validateChallenge[S algebra.PrimeFieldElement[S]](challenge *Challenge[S], field algebra.PrimeField[S]) error {
	if challenge == nil {
		return ErrInvalidArgument.WithMessage("challenge must not be nil")
	}
	for _, scalar := range []S{challenge.y, challenge.z} {
		if utils.IsNil(scalar) {
			return ErrInvalidArgument.WithMessage("challenge scalar must not be nil")
		}
		if scalar.Structure().Name() != field.Name() {
			return ErrInvalidArgument.WithMessage("challenge belongs to a different field")
		}
		if scalar.IsZero() {
			return ErrInvalidArgument.WithMessage("challenge scalar must be non-zero")
		}
	}
	return nil
}
