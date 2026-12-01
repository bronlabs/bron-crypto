package paillierrange

import (
	"fmt"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// sigmaChallenge is the challenge type of the consistency Σ-protocol.
type sigmaChallenge = sigma.ChallengeBytes

const (
	transcriptLabel = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE-"
	parametersLabel = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE_PARAMETERS-"
	statementLabel  = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE_STATEMENT-"
	digitsLabel     = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE_DIGITS-"
	commitmentLabel = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE_COMMITMENT-"
	challengeLabel  = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE_CHALLENGE-"
	responseLabel   = "BRON_CRYPTO_LINDELL_SEGEV26_PAILLIER_RANGE_RESPONSE-"
)

// bindTranscript domain-separates the transcript and absorbs the public
// parameters and the statement (N, c). Both parties call it before absorbing
// the digit commitments and the Σ-protocol commitment; the aggregated range
// proof then binds its own instance on the same transcript.
func bindTranscript[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tape transcripts.Transcript, params *Parameters[E, S], publicKey *paillier.PublicKey, ciphertext *paillier.Ciphertext) {
	tape.AppendDomainSeparator(fmt.Sprintf("%s%s-%d-%d", transcriptLabel, Name, params.DigitBits(), params.Count()))
	tape.AppendBytes(parametersLabel, params.Bytes())
	tape.AppendBytes(statementLabel, (&Statement{publicKey: publicKey, ciphertext: ciphertext}).Bytes())
}

// extractChallenge derives the t·ℓ challenge bits of the consistency
// Σ-protocol from the transcript.
func extractChallenge(tape transcripts.Transcript) (sigmaChallenge, error) {
	out, err := tape.ExtractBytes(challengeLabel, consistency.ChallengeBytesLength)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract challenge from transcript")
	}
	return out, nil
}
