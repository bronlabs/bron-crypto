package dkg

import (
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/pdl"
	"github.com/bronlabs/bron-crypto/pkg/proofs/paillier/pailliern"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
)

// ComponentProof carries the Paillier encryption of one raw MSP-share
// component and the PDL proof that it encrypts the discrete logarithm of the
// corresponding public share component. Row is the absolute row identifier
// in the public MSP.
type ComponentProof[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	Row        int                  `cbor:"Row"`
	Ciphertext *paillier.Ciphertext `cbor:"Ciphertext"`
	Proof      *pdl.Proof[P, S]     `cbor:"Proof"`
}

// Round1Broadcast is the only message of the protocol: the sender's Paillier
// public key with its validity proof, the sender's integer-commitment
// parameters with the proof that they hide, and one encrypted, proven
// component per row of the sender's raw MSP share.
type Round1Broadcast[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	PaillierPublicKey  *paillier.PublicKey        `cbor:"PaillierPublicKey"`
	PaillierProof      *pailliern.Proof           `cbor:"PaillierProof"`
	CommitmentKey      *intcom.CommitmentKey      `cbor:"CommitmentKey"`
	CommitmentKeyProof compiler.NIZKPoKProof      `cbor:"CommitmentKeyProof"`
	Components         []*ComponentProof[P, B, S] `cbor:"Components"`
}

// Validate checks the message shape at the deserialisation boundary: the
// Paillier and integer-commitment modulus lengths, the exact sorted MSP row
// set of the sender, that every ciphertext is a unit under the sender's key,
// and that every proof is present. Explicit absolute row identifiers prevent
// component reordering. The proofs themselves are verified when the round
// is processed.
func (m *Round1Broadcast[P, B, S]) Validate(participant *Participant[P, B, S], sender sharing.ID) error {
	if m == nil || m.PaillierPublicKey == nil || m.PaillierProof == nil || m.CommitmentKey == nil || len(m.CommitmentKeyProof) == 0 {
		return ErrValidation.WithMessage("missing fields in Round1Broadcast message")
	}
	if m.PaillierPublicKey.Group().N().TrueLen() != participant.paillierKeyLen {
		return ErrValidation.WithMessage("invalid Paillier public key size in Round1Broadcast message")
	}
	if m.CommitmentKey.Group().Modulus().TrueLen() != participant.paillierKeyLen {
		return ErrValidation.WithMessage("invalid commitment key size in Round1Broadcast message")
	}
	expectedRows := participant.shareRows(sender)
	if len(m.Components) != len(expectedRows) {
		return ErrValidation.WithMessage("component count does not match MSP row count %d", len(expectedRows))
	}
	for i, row := range expectedRows {
		component := m.Components[i]
		if component == nil || component.Row != row {
			return ErrValidation.WithMessage("component %d has the wrong MSP row identifier", i)
		}
		if component.Ciphertext == nil || component.Ciphertext.Value() == nil ||
			!m.PaillierPublicKey.CiphertextGroup().Contains(component.Ciphertext.Value()) {

			return ErrValidation.WithMessage("ciphertext for MSP row %d is not a unit under the sender's Paillier key", row)
		}
		if component.Proof == nil {
			return ErrValidation.WithMessage("missing PDL proof for MSP row %d", row)
		}
	}
	return nil
}
