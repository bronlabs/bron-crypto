package wip

import (
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	transcriptLabel = "BRON_CRYPTO_BPPLUS_WIP-"
	parametersLabel = "BRON_CRYPTO_BPPLUS_WIP_PARAMETERS-"
	statementLabel  = "BRON_CRYPTO_BPPLUS_WIP_STATEMENT-"
	messageLabel    = "BRON_CRYPTO_BPPLUS_WIP_MESSAGE-"
	challengeLabel  = "BRON_CRYPTO_BPPLUS_WIP_CHALLENGE-"
)

// bindTranscript domain-separates the transcript and absorbs the public
// parameters and the statement, so that every Fiat–Shamir challenge depends on
// them. Both parties call it before absorbing the first prover message.
func bindTranscript[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, params *Parameters[E, S], statement *Statement[E, S]) {
	tape.AppendDomainSeparator(fmt.Sprintf("%s%s-%d", transcriptLabel, Name, params.Length()))
	tape.AppendBytes(parametersLabel, params.Bytes())
	tape.AppendBytes(statementLabel, statement.Bytes())
}

// extractChallenge derives the next non-zero challenge e ∈ Z_q^* from the
// transcript. Extraction ratchets the transcript, so the rejection loop is
// deterministic for both parties.
func extractChallenge[S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, field algebra.PrimeField[S]) (S, error) {
	for range maxExtractionAttempts {
		e, err := transcripts.Extract(tape, challengeLabel, field)
		if err != nil {
			return *new(S), errs.Wrap(err).WithMessage("could not extract challenge from transcript")
		}
		if !e.IsZero() {
			return e, nil
		}
	}
	return *new(S), ErrFailed.WithMessage("could not derive a non-zero challenge")
}

// validateChallenge checks that a challenge is a non-zero element of the
// argument's scalar field.
func validateChallenge[S algebra.PrimeFieldElement[S]](challenge S, field algebra.PrimeField[S]) error {
	if utils.IsNil(challenge) {
		return ErrInvalidArgument.WithMessage("challenge must not be nil")
	}
	if challenge.Structure().Name() != field.Name() {
		return ErrInvalidArgument.WithMessage("challenge belongs to a different field")
	}
	if challenge.IsZero() {
		return ErrInvalidArgument.WithMessage("challenge must be non-zero")
	}
	return nil
}
