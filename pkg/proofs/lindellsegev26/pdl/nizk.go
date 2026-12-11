package pdl

import (
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	transcriptLabel = "BRON_CRYPTO_LINDELL_SEGEV26_PDL-"
	parametersLabel = "BRON_CRYPTO_LINDELL_SEGEV26_PDL_PARAMETERS-"
	statementLabel  = "BRON_CRYPTO_LINDELL_SEGEV26_PDL_STATEMENT-"
	firstLabel      = "BRON_CRYPTO_LINDELL_SEGEV26_PDL_ROUND1-"
	challengeLabel  = "BRON_CRYPTO_LINDELL_SEGEV26_PDL_CHALLENGE-"
	responseLabel   = "BRON_CRYPTO_LINDELL_SEGEV26_PDL_RESPONSE-"
)

// bindTranscript domain-separates the transcript and absorbs the public
// parameters and the statement. Both parties call it before absorbing
// (c_r, R); the Paillier range argument then binds its own instance on the
// same transcript.
func bindTranscript[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, params *Parameters[E, S], statement *Statement[E, S]) {
	tape.AppendDomainSeparator(fmt.Sprintf("%s%s-%d-%d", transcriptLabel, Name, params.DigitBits(), params.Count()))
	tape.AppendBytes(parametersLabel, params.Bytes())
	tape.AppendBytes(statementLabel, statement.Bytes())
}

// extractChallenge derives the challenge e from the transcript.
func extractChallenge(tape transcripts.Transcript, length int) ([]byte, error) {
	out, err := tape.ExtractBytes(challengeLabel, uint(length))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract challenge from transcript")
	}
	return out, nil
}
