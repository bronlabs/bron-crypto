package dkg_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/dkg/trusteddealer"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/cnf"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/dkg"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/proofs"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/pdl"
	"github.com/bronlabs/bron-crypto/pkg/proofs/paillier/pailliern"
)

type (
	k256Participant = dkg.Participant[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	k256Broadcast   = dkg.Round1Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	k256Component   = dkg.ComponentProof[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	k256Shard       = lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	k256BaseShards  = ds.Map[sharing.ID, *mpc.BaseShard[*k256.Point, *k256.Scalar]]
)

// cnf2of3 is a sharing whose shares have more than one component.
func cnf2of3(t *testing.T) accessstructures.Monotone {
	t.Helper()
	thresholdAccessStructure, err := threshold.NewThresholdAccessStructure(2, sharing.NewOrdinalShareholderSet(3))
	require.NoError(t, err)
	accessStructure, err := cnf.ConvertToCNF(thresholdAccessStructure)
	require.NoError(t, err)
	return accessStructure
}

// setup deals the access structure over three shareholders and runs round 1
// for every participant.
func setup(t *testing.T, accessStructure accessstructures.Monotone) (map[sharing.ID]*k256Participant, []*k256Participant, map[sharing.ID]*k256Broadcast) {
	t.Helper()
	baseShards, err := trusteddealer.Deal(k256.NewCurve(), accessStructure, pcg.NewRandomised())
	require.NoError(t, err)
	return setupSession(t, accessStructure, baseShards)
}

// setupSession starts a fresh session over the given base shards and runs
// round 1 for every participant.
func setupSession(t *testing.T, accessStructure accessstructures.Monotone, baseShards k256BaseShards) (map[sharing.ID]*k256Participant, []*k256Participant, map[sharing.ID]*k256Broadcast) {
	t.Helper()
	curve := k256.NewCurve()
	shareholders := accessStructure.Shareholders()

	contexts := session_testutils.MakeRandomContexts(t, shareholders, pcg.NewRandomised())
	participants := make(map[sharing.ID]*k256Participant, shareholders.Size())
	participantList := make([]*k256Participant, 0, shareholders.Size())
	for id := range shareholders.Iter() {
		baseShard, ok := baseShards.Get(id)
		require.True(t, ok)
		participant, err := dkg.NewParticipant(contexts[id], baseShard, 1280, curve, pcg.NewRandomised())
		require.NoError(t, err)
		participants[id] = participant
		participantList = append(participantList, participant)
	}
	broadcasts := make(map[sharing.ID]*k256Broadcast, shareholders.Size())
	for id, participant := range participants {
		broadcast, err := participant.Round1()
		require.NoError(t, err)
		broadcasts[id] = broadcast
	}
	return participants, participantList, broadcasts
}

// withComponents returns a copy of the broadcast with the components replaced.
func withComponents(broadcast *k256Broadcast, components []*k256Component) *k256Broadcast {
	tampered := *broadcast
	tampered.Components = components
	return &tampered
}

func cloneComponents(broadcast *k256Broadcast) []*k256Component {
	components := slices.Clone(broadcast.Components)
	for i, component := range components {
		copied := *component
		components[i] = &copied
	}
	return components
}

func TestRound1BroadcastValidation(t *testing.T) {
	t.Parallel()
	participants, _, broadcasts := setup(t, cnf2of3(t))
	broadcast := broadcasts[1]
	receiver := participants[2]
	require.Greater(t, len(broadcast.Components), 1)
	require.NoError(t, broadcast.Validate(receiver, 1))

	var nilBroadcast *k256Broadcast
	require.ErrorIs(t, nilBroadcast.Validate(receiver, 1), dkg.ErrValidation)

	t.Run("missing Paillier proof", func(t *testing.T) {
		t.Parallel()
		tampered := *broadcast
		tampered.PaillierProof = nil
		require.ErrorIs(t, tampered.Validate(receiver, 1), dkg.ErrValidation)
	})
	t.Run("missing commitment key or proof", func(t *testing.T) {
		t.Parallel()
		tampered := *broadcast
		tampered.CommitmentKey = nil
		require.ErrorIs(t, tampered.Validate(receiver, 1), dkg.ErrValidation)
		tampered = *broadcast
		tampered.CommitmentKeyProof = nil
		require.ErrorIs(t, tampered.Validate(receiver, 1), dkg.ErrValidation)
	})
	t.Run("wrong key length", func(t *testing.T) {
		t.Parallel()
		secretKey, err := paillier.SampleSecretKey(512, pcg.NewRandomised())
		require.NoError(t, err)
		tampered := *broadcast
		tampered.PaillierPublicKey = secretKey.Public()
		require.ErrorContains(t, tampered.Validate(receiver, 1), "invalid Paillier public key size")
	})
	t.Run("wrong commitment key length", func(t *testing.T) {
		t.Parallel()
		commitmentKey, err := intcom.SampleCommitmentKey(512, pcg.NewRandomised())
		require.NoError(t, err)
		tampered := *broadcast
		tampered.CommitmentKey = commitmentKey
		require.ErrorContains(t, tampered.Validate(receiver, 1), "invalid commitment key size")
	})
	t.Run("wrong component count", func(t *testing.T) {
		t.Parallel()
		require.ErrorContains(t, withComponents(broadcast, broadcast.Components[:1]).Validate(receiver, 1), "component count")
	})
	t.Run("nil component", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		components[0] = nil
		require.ErrorContains(t, withComponents(broadcast, components).Validate(receiver, 1), "wrong MSP row identifier")
	})
	t.Run("reordered rows", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		components[0], components[1] = components[1], components[0]
		require.ErrorContains(t, withComponents(broadcast, components).Validate(receiver, 1), "wrong MSP row identifier")
	})
	t.Run("ciphertext under another key", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		components[0].Ciphertext = broadcasts[3].Components[0].Ciphertext
		require.ErrorContains(t, withComponents(broadcast, components).Validate(receiver, 1), "not a unit under the sender's Paillier key")
	})
	t.Run("missing PDL proof", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		components[0].Proof = nil
		require.ErrorContains(t, withComponents(broadcast, components).Validate(receiver, 1), "missing PDL proof")
	})
}

// round2With delivers the (possibly tampered) broadcasts to receiver through
// a CBOR round trip and runs its round 2.
func round2With(t *testing.T, participantList []*k256Participant, receiver *k256Participant, broadcasts map[sharing.ID]*k256Broadcast) error {
	t.Helper()
	inputs := ntu.MapBroadcastO2I(t, participantList, broadcasts)
	_, err := receiver.Round2(inputs[receiver.SharingID()])
	return err
}

func TestRound2RejectsTamperedProofs(t *testing.T) {
	t.Parallel()
	participants, participantList, broadcasts := setup(t, cnf2of3(t))
	broadcast := broadcasts[1]

	// requireAttributedRejection checks that receiver 2 rejects the tampered
	// broadcast of sender 1 with a verification error attributed to sender 1.
	requireAttributedRejection := func(t *testing.T, tampered *k256Broadcast, sentinel error) error {
		t.Helper()
		tamperedBroadcasts := maps.Clone(broadcasts)
		tamperedBroadcasts[1] = tampered
		var err error
		require.NotPanics(t, func() { err = round2With(t, participantList, participants[2], tamperedBroadcasts) })
		require.ErrorIs(t, err, sentinel)
		culprit, ok := errs.HasTag(err, base.IdentifiableAbortPartyIDTag)
		require.True(t, ok, "the error must name the sender")
		require.Equal(t, sharing.ID(1), culprit)
		return err
	}

	t.Run("Paillier key and proof of another party", func(t *testing.T) {
		t.Parallel()
		// Party 3's whole broadcast relabelled with party 1's rows passes the
		// shape checks; the key proof must still fail because its transcript
		// names the prover.
		components := cloneComponents(broadcasts[3])
		for i, component := range components {
			component.Row = broadcast.Components[i].Row
		}
		tampered := *broadcasts[3]
		tampered.Components = components
		require.NoError(t, tampered.Validate(participants[2], 1))
		err := requireAttributedRejection(t, &tampered, proofs.ErrVerificationFailed)
		require.Contains(t, fmt.Sprintf("%+v", err), "Paillier-key validity")
	})
	t.Run("tampered Paillier-key proof", func(t *testing.T) {
		t.Parallel()
		roots := slices.Clone(broadcast.PaillierProof.Roots())
		roots[0] = roots[0].Increment()
		proof, err := pailliern.NewProof(roots)
		require.NoError(t, err)
		tampered := *broadcast
		tampered.PaillierProof = proof
		requireAttributedRejection(t, &tampered, proofs.ErrVerificationFailed)
	})
	t.Run("commitment-parameters proof of another party", func(t *testing.T) {
		t.Parallel()
		tampered := *broadcast
		tampered.CommitmentKeyProof = broadcasts[3].CommitmentKeyProof
		requireAttributedRejection(t, &tampered, proofs.ErrVerificationFailed)
	})
	t.Run("commitment key of another party", func(t *testing.T) {
		t.Parallel()
		tampered := *broadcast
		tampered.CommitmentKey = broadcasts[3].CommitmentKey
		requireAttributedRejection(t, &tampered, proofs.ErrVerificationFailed)
	})
	t.Run("tampered PDL response", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		original := components[0].Proof
		response, err := pdl.NewResponse(original.Response().Integer().Increment(), original.Response().Nonce())
		require.NoError(t, err)
		proof, err := pdl.NewProof(original.First(), response, original.RangeProof())
		require.NoError(t, err)
		components[0].Proof = proof
		requireAttributedRejection(t, withComponents(broadcast, components), proofs.ErrVerificationFailed)
	})
	t.Run("ciphertext of a different value", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		one, err := paillier.NewPlaintext(broadcast.PaillierPublicKey.PlaintextGroup().One())
		require.NoError(t, err)
		shifted, err := broadcast.PaillierPublicKey.Shift(components[0].Ciphertext, one)
		require.NoError(t, err)
		components[0].Ciphertext = shifted
		requireAttributedRejection(t, withComponents(broadcast, components), proofs.ErrVerificationFailed)
	})
	t.Run("proof of another row", func(t *testing.T) {
		t.Parallel()
		components := cloneComponents(broadcast)
		components[0].Ciphertext, components[1].Ciphertext = components[1].Ciphertext, components[0].Ciphertext
		components[0].Proof, components[1].Proof = components[1].Proof, components[0].Proof
		requireAttributedRejection(t, withComponents(broadcast, components), proofs.ErrVerificationFailed)
	})
	t.Run("honest broadcasts are accepted", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, round2With(t, participantList, participants[3], broadcasts))
	})
}

// TestRound2VerifiesUnqualifiedPeers uses a 3-of-3 structure, in which no
// pair can sign, so nothing is stored; every broadcast must still be
// verified and a bad one attributed to its sender.
func TestRound2VerifiesUnqualifiedPeers(t *testing.T) {
	t.Parallel()
	accessStructure, err := threshold.NewThresholdAccessStructure(3, sharing.NewOrdinalShareholderSet(3))
	require.NoError(t, err)
	participants, participantList, broadcasts := setup(t, accessStructure)

	roots := slices.Clone(broadcasts[1].PaillierProof.Roots())
	roots[0] = roots[0].Increment()
	proof, err := pailliern.NewProof(roots)
	require.NoError(t, err)
	tampered := *broadcasts[1]
	tampered.PaillierProof = proof
	tamperedBroadcasts := maps.Clone(broadcasts)
	tamperedBroadcasts[1] = &tampered

	err = round2With(t, participantList, participants[2], tamperedBroadcasts)
	require.ErrorIs(t, err, proofs.ErrVerificationFailed)
	culprit, ok := errs.HasTag(err, base.IdentifiableAbortPartyIDTag)
	require.True(t, ok)
	require.Equal(t, sharing.ID(1), culprit)

	inputs := ntu.MapBroadcastO2I(t, participantList, broadcasts)
	shard, err := participants[3].Round2(inputs[3])
	require.NoError(t, err)
	require.Zero(t, shard.PaillierPublicKeys().Size())
	require.Zero(t, shard.EncryptedShares().Size())
}

// TestRound2RejectsReplayedBroadcasts runs two sessions over the same base
// shards and delivers the broadcasts of the first to a participant of the
// second: every proof is bound to the session transcript, so the replayed
// broadcast of the first other party is rejected and attributed to it.
func TestRound2RejectsReplayedBroadcasts(t *testing.T) {
	t.Parallel()
	accessStructure := cnf2of3(t)
	baseShards, err := trusteddealer.Deal(k256.NewCurve(), accessStructure, pcg.NewRandomised())
	require.NoError(t, err)
	_, _, replayed := setupSession(t, accessStructure, baseShards)
	participants, participantList, _ := setupSession(t, accessStructure, baseShards)

	err = round2With(t, participantList, participants[2], replayed)
	require.ErrorIs(t, err, proofs.ErrVerificationFailed)
	require.Contains(t, fmt.Sprintf("%+v", err), "Paillier-key validity")
	culprit, ok := errs.HasTag(err, base.IdentifiableAbortPartyIDTag)
	require.True(t, ok)
	require.Equal(t, sharing.ID(1), culprit)
}

func TestShardCBORRoundTrip(t *testing.T) {
	t.Parallel()
	participants, participantList, broadcasts := setup(t, cnf2of3(t))
	inputs := ntu.MapBroadcastO2I(t, participantList, broadcasts)
	shard, err := participants[1].Round2(inputs[1])
	require.NoError(t, err)
	require.Greater(t, len(shard.EncryptedShare()), 1)
	require.Equal(t, 2, shard.PaillierPublicKeys().Size())

	data, err := serde.MarshalCBOR(shard)
	require.NoError(t, err)
	decoded, err := serde.UnmarshalCBOR[*k256Shard](data)
	require.NoError(t, err)
	require.True(t, shard.Equal(decoded))
	require.True(t, decoded.Equal(shard))
	require.Equal(t, shard.PaillierPublicKeys().Size(), decoded.PaillierPublicKeys().Size())
	require.Equal(t, shard.CommitmentKeys().Size(), decoded.CommitmentKeys().Size())
	require.Equal(t, shard.EncryptedShares().Size(), decoded.EncryptedShares().Size())

	var zero k256Shard
	require.Error(t, zero.UnmarshalCBOR(data[:len(data)/2]))
}

func TestRoundOrder(t *testing.T) {
	t.Parallel()
	participants, participantList, broadcasts := setup(t, cnf2of3(t))
	_, err := participants[1].Round1()
	require.ErrorIs(t, err, dkg.ErrRound, "Round1 twice")
	inputs := ntu.MapBroadcastO2I(t, participantList, broadcasts)
	_, err = participants[1].Round2(inputs[1])
	require.NoError(t, err)
	_, err = participants[1].Round2(inputs[1])
	require.ErrorIs(t, err, dkg.ErrRound, "Round2 twice")
	empty := hashmap.NewComparable[sharing.ID, *k256Broadcast]().Freeze()
	_, err = participants[2].Round2(empty)
	require.Error(t, err, "Round2 without messages")
}
