package dkg

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/pdl"
	"github.com/bronlabs/bron-crypto/pkg/proofs/paillier/pailliern"
	"github.com/bronlabs/bron-crypto/pkg/proofs/prm"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
)

// Round1 samples the local Paillier key and proves its validity, samples the
// local integer-commitment parameters and proves that they hide, and
// encrypts and proves every component of the local raw MSP share. The result
// is the participant's only message.
func (p *Participant[P, B, S]) Round1() (*Round1Broadcast[P, B, S], error) {
	if p.round != 1 {
		return nil, ErrRound.WithMessage(invalidRoundMessage, 1, p.round)
	}

	rows := p.shareRows(p.SharingID())
	shareValues := p.baseShard.Share().Value()
	publicShare, ok := p.baseShard.PublicKeyShares().Get(p.SharingID())
	if !ok || publicShare == nil {
		return nil, ErrMissing.WithMessage("could not find the local public key share")
	}
	if len(shareValues) != len(rows) || len(publicShare.Value()) != len(rows) {
		return nil, ErrInvalidArgument.WithMessage("local MSP share component count does not match its row count")
	}

	secretKey, err := paillier.SampleSecretKey(uint(p.paillierKeyLen), p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot generate Paillier secret key")
	}
	publicKey := secretKey.Public()

	keyProver, err := pailliern.NewProver(secretKey)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create Paillier-key validity prover")
	}
	keyProof, err := keyProver.ProveNonInteractively(p.keyProofTranscript(p.SharingID()))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot prove Paillier-key validity")
	}

	// Integer-commitment parameters for the partial-signature proofs this
	// party will verify as the primary. The trapdoor is dropped after the
	// proof, as the paper prescribes.
	trapdoorKey, err := intcom.SampleTrapdoorKey(uint(p.paillierKeyLen), p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot generate integer-commitment parameters")
	}
	commitmentKey := trapdoorKey.Export()
	commitmentKeyProof, err := p.proveCommitmentKey(commitmentKey, trapdoorKey)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot prove the integer-commitment parameters")
	}
	signingProtocol, err := p.signingProtocol(commitmentKey, len(rows))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot check the Paillier modulus against the signing bound")
	}
	if err := signingProtocol.ValidatePublicKey(publicKey); err != nil {
		return nil, errs.Wrap(err).WithMessage("Paillier modulus is too small to sign with %d share components", len(rows))
	}

	components := make([]*ComponentProof[P, B, S], len(rows))
	for i, row := range rows {
		value, err := num.N().FromBytes(shareValues[i].Bytes())
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot convert share component for MSP row %d to an integer", row)
		}
		plaintext, err := paillier.NewPlaintextFromNat(value, publicKey.PlaintextGroup().Modulus())
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot convert share component for MSP row %d to a plaintext", row)
		}
		nonce, err := publicKey.SampleNonce(p.prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot sample Paillier nonce for MSP row %d", row)
		}
		ciphertext, err := publicKey.EncryptWithNonce(plaintext, nonce)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot encrypt share component for MSP row %d", row)
		}
		statement, err := pdl.NewStatement(publicKey, ciphertext, publicShare.Value()[i])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot form PDL statement for MSP row %d", row)
		}
		witness, err := pdl.NewWitness(value, nonce)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot form PDL witness for MSP row %d", row)
		}
		prover, err := pdl.NewProver(p.rangeParams, statement, witness, p.prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot create PDL prover for MSP row %d", row)
		}
		proof, err := prover.ProveNonInteractively(p.componentProofTranscript(p.SharingID(), row))
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot prove encrypted discrete log for MSP row %d", row)
		}
		components[i] = &ComponentProof[P, B, S]{
			Row:        row,
			Ciphertext: ciphertext,
			Proof:      proof,
		}
	}

	p.state.myPaillierSk = secretKey
	p.state.myBroadcast = &Round1Broadcast[P, B, S]{
		PaillierPublicKey:  publicKey,
		PaillierProof:      keyProof,
		CommitmentKey:      commitmentKey,
		CommitmentKeyProof: commitmentKeyProof,
		Components:         components,
	}
	p.round++
	return p.state.myBroadcast, nil
}

// proveCommitmentKey proves that the local integer-commitment parameters
// satisfy g ∈ ⟨h⟩, which is what makes commitments under them hiding for
// every peer that will prove to this party.
func (p *Participant[P, B, S]) proveCommitmentKey(commitmentKey *intcom.CommitmentKey, trapdoorKey *intcom.TrapdoorKey) (compiler.NIZKPoKProof, error) {
	statement, err := prm.NewStatement(commitmentKey)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the commitment-parameters statement")
	}
	witness, err := prm.NewWitness(trapdoorKey)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot form the commitment-parameters witness")
	}
	prover, err := p.prmScheme.NewProver(p.commitmentKeyProofContext(p.SharingID()))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the commitment-parameters prover")
	}
	proof, err := prover.Prove(statement, witness)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot prove the commitment parameters")
	}
	return proof, nil
}

// Round2 verifies the broadcast of every other participant, keeps the
// material of the qualified peers, absorbs every party's Paillier key and
// ciphertexts into the session transcript, and outputs the shard. Every
// broadcast is verified, not only those of the qualified peers, so that all
// honest participants reach the same verdict on the same broadcasts and each
// of them can attribute a failure to its sender.
func (p *Participant[P, B, S]) Round2(input network.RoundMessages[*Round1Broadcast[P, B, S], *Participant[P, B, S]]) (*lindell17.Shard[P, B, S], error) {
	if p.round != 2 {
		return nil, ErrRound.WithMessage(invalidRoundMessage, 2, p.round)
	}
	if err := network.ValidateIncomingMessages(p, p.ctx.OtherPartiesOrdered(), input); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid incoming round-1 messages")
	}

	for id := range p.ctx.OtherPartiesOrdered() {
		message, _ := input.Get(id)
		ciphertexts, err := p.verifyBroadcast(id, message)
		if err != nil {
			return nil, errs.Wrap(err).WithTag(base.IdentifiableAbortPartyIDTag, id).WithMessage("cannot verify the broadcast of participant %d", id)
		}
		if !p.baseShard.MSP().Accepts(p.SharingID(), id) {
			continue
		}
		p.state.theirPaillierPublicKeys[id] = message.PaillierPublicKey
		p.state.theirCommitmentKeys[id] = message.CommitmentKey
		p.state.theirEncryptedShares[id] = ciphertexts
	}

	for id := range p.ctx.AllPartiesOrdered() {
		message := p.state.myBroadcast
		if id != p.SharingID() {
			message, _ = input.Get(id)
		}
		p.absorbBroadcast(id, message)
	}

	encryptedShare := make([]*paillier.Ciphertext, len(p.state.myBroadcast.Components))
	for i, component := range p.state.myBroadcast.Components {
		encryptedShare[i] = component.Ciphertext
	}
	auxInfo, err := lindell17.NewAuxiliaryInfo(
		p.state.myPaillierSk,
		p.state.myBroadcast.CommitmentKey,
		encryptedShare,
		hashmap.NewComparableFromNativeLike(p.state.theirPaillierPublicKeys).Freeze(),
		hashmap.NewComparableFromNativeLike(p.state.theirCommitmentKeys).Freeze(),
		hashmap.NewComparableFromNativeLike(p.state.theirEncryptedShares).Freeze(),
	)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create auxiliary info")
	}
	shard, err := lindell17.NewShard(p.baseShard, auxInfo)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create Lindell17 shard")
	}
	p.round++
	return shard, nil
}

// verifyBroadcast checks a participant's Paillier-key validity proof, then
// the proof of its integer-commitment parameters and that its Paillier
// modulus is large enough to sign with its components, and then, for every
// row, the PDL proof against the participant's public share component from
// the base shard. The key proof comes first because the PDL argument assumes
// gcd(N, φ(N)) = 1.
func (p *Participant[P, B, S]) verifyBroadcast(id sharing.ID, message *Round1Broadcast[P, B, S]) ([]*paillier.Ciphertext, error) {
	publicKey := message.PaillierPublicKey
	keyVerifier, err := pailliern.NewVerifier(publicKey, p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid Paillier public key")
	}
	if err := keyVerifier.VerifyNonInteractively(p.keyProofTranscript(id), message.PaillierProof); err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to verify Paillier-key validity")
	}
	if err := p.verifyCommitmentKey(id, message.CommitmentKey, message.CommitmentKeyProof); err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to verify the integer-commitment parameters")
	}
	signingProtocol, err := p.signingProtocol(message.CommitmentKey, len(message.Components))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot check the Paillier modulus against the signing bound")
	}
	if err := signingProtocol.ValidatePublicKey(publicKey); err != nil {
		return nil, errs.Wrap(err).WithMessage("Paillier modulus is too small to sign with %d share components", len(message.Components))
	}

	publicShare, ok := p.baseShard.PublicKeyShares().Get(id)
	if !ok || publicShare == nil {
		return nil, ErrMissing.WithMessage("could not find public key share")
	}
	if len(publicShare.Value()) != len(message.Components) {
		return nil, base.ErrAbort.WithMessage("component count does not match the public MSP share")
	}
	ciphertexts := make([]*paillier.Ciphertext, len(message.Components))
	for i, component := range message.Components {
		statement, err := pdl.NewStatement(publicKey, component.Ciphertext, publicShare.Value()[i])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot form PDL statement for MSP row %d", component.Row)
		}
		verifier, err := pdl.NewVerifier(p.rangeParams, statement, p.prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot create PDL verifier for MSP row %d", component.Row)
		}
		if err := verifier.VerifyNonInteractively(p.componentProofTranscript(id, component.Row), component.Proof); err != nil {
			return nil, errs.Wrap(err).WithMessage("failed to verify encrypted discrete log for MSP row %d", component.Row)
		}
		ciphertexts[i] = component.Ciphertext
	}
	return ciphertexts, nil
}

// verifyCommitmentKey verifies the proof that g ∈ ⟨h⟩ for a participant's
// integer-commitment parameters.
func (p *Participant[P, B, S]) verifyCommitmentKey(id sharing.ID, commitmentKey *intcom.CommitmentKey, proof compiler.NIZKPoKProof) error {
	statement, err := prm.NewStatement(commitmentKey)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid integer-commitment parameters")
	}
	verifier, err := p.prmScheme.NewVerifier(p.commitmentKeyProofContext(id))
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the commitment-parameters verifier")
	}
	if err := verifier.Verify(statement, proof); err != nil {
		return errs.Wrap(err).WithMessage("commitment-parameters proof rejected")
	}
	return nil
}

// absorbBroadcast ratchets the session transcript forward with the public
// outcome of one party's broadcast: its Paillier modulus, its
// integer-commitment parameters and its ciphertexts.
func (p *Participant[P, B, S]) absorbBroadcast(id sharing.ID, message *Round1Broadcast[P, B, S]) {
	tape := p.ctx.Transcript()
	tape.AppendBytes(paillierKeyLabel, idBytes(id), message.PaillierPublicKey.Group().N().BytesBE())
	tape.AppendBytes(commitmentKeyLabel, idBytes(id), message.CommitmentKey.Group().Modulus().BytesBE(), message.CommitmentKey.S().Bytes(), message.CommitmentKey.T().Bytes())
	for _, component := range message.Components {
		tape.AppendBytes(ciphertextLabel, idBytes(id), component.Ciphertext.Bytes())
	}
}
