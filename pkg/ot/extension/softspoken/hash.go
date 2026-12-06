package softspoken

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

// hashInstanceLabel labels the extraction of the hash instance of one
// extension from the transcript.
const hashInstanceLabel = "BRON_CRYPTO-SOFTSPOKEN-HASH-INSTANCE"

// extractHash derives the hash H of the randomisation step of KOS15 Figure 10
// for one extension, the random oracle of the one-message SoftSpokenOT of
// DKLs23 Section 5.1: ot.TCCRHash with its instance identifier extracted from
// the transcript once the receiver's columns and check responses are bound to
// it. Every output is thus bound to the session and to the whole exchange so
// far, and no (instance, j) pair repeats across sessions or extensions. Each
// extension is one instance of the hash with the OT index j as the tweak, so
// the two hashes of one OT, on q_j and q_j ⊕ Δ, are the tweak multiplicity
// μ = 2 of its bound.
func extractHash(transcript transcripts.Transcript) (*ot.TCCRHash, error) {
	raw, err := transcript.ExtractBytes(hashInstanceLabel, ot.BlockBytes)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot extract the hash instance")
	}
	var instance ot.Block
	if err := instance.SetBytes(raw); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot extract the hash instance")
	}
	return ot.NewTCCRHash(&instance), nil
}
