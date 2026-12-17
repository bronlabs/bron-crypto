package signing_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p521"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	baseprng "github.com/bronlabs/bron-crypto/pkg/base/prng"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/dkg/gennaro"
	dkgtu "github.com/bronlabs/bron-crypto/pkg/mpc/dkg/gennaro/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/cggmp21"
	auxdkg "github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/cggmp21/keygen/dkg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/cggmp21/keygen/trusteddealer"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/cggmp21/signing"
	"github.com/bronlabs/bron-crypto/pkg/network"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
	sigecdsa "github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

func TestSigning_Threshold2Of3(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("short mode signs only over shards from the DKG")
	}

	prng := baseprng.NewThreadSafeReader(pcg.NewRandomised())
	curve := k256.NewCurve()
	keyLen := 2048
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards, err := trusteddealer.Deal(curve, accessStructure, keyLen, prng)
	require.NoError(t, err)
	require.Len(t, shards, 3)

	suite, err := sigecdsa.NewSuite(curve, sha256.New)
	require.NoError(t, err)
	message := []byte("hello from cggmp21 threshold signing")
	signingQuorum := hashset.NewComparable[sharing.ID](1, 2).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, signingQuorum, prng)

	runners := make(map[sharing.ID]network.Runner[*signing.SignResult[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]])
	for id := range signingQuorum.Iter() {
		shard, ok := shards[id]
		require.True(t, ok)
		runner, err := signing.NewRunner(ctxs[id], suite, shard, message, pcg.NewRandomised())
		require.NoError(t, err)
		runners[id] = runner
	}

	results, notifications := ntu.TestExecuteRunners(t, runners)
	require.Len(t, results, signingQuorum.Size())
	ntu.RequireRoundCompletedNotifications(t, notifications, signingQuorum, signing.ProtocolName, 4)

	verifier, err := sigecdsa.NewVerifier(suite)
	require.NoError(t, err)

	partialSignatures := make(map[sharing.ID]*cggmp21.PartialSignature[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	for id, result := range results {
		require.NotNil(t, result)
		require.NotNil(t, result.PartialSignature())
		require.NotNil(t, result.PartialSignatureCosigningAggregator())
		partialSignatures[id] = result.PartialSignature()
	}

	var expected *sigecdsa.Signature[*k256.Scalar]
	for id := range signingQuorum.Iter() {
		result, ok := results[id]
		require.True(t, ok)
		signature, err := result.PartialSignatureCosigningAggregator().Aggregate(partialSignatures)
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(signature, shards[1].PublicKey(), message))
		if expected == nil {
			expected = signature
		} else {
			require.True(t, expected.Equal(signature))
		}
	}

	var expectedTranscript []byte
	for id := range signingQuorum.Iter() {
		transcript, err := ctxs[id].Transcript().ExtractBytes("transcript consistency", 32)
		require.NoError(t, err)
		if expectedTranscript == nil {
			expectedTranscript = transcript
		} else {
			require.Equal(t, expectedTranscript, transcript)
		}
	}
}

// TestSigning_Threshold2Of3_P521 signs on P-521 with dealt shards, whose
// 528-bit kappa needs a Paillier modulus of at least l' + epsilon = 3696 bits.
func TestSigning_Threshold2Of3_P521(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("short mode signs only over shards from the DKG")
	}

	prng := baseprng.NewThreadSafeReader(pcg.NewRandomised())
	curve := p521.NewCurve()
	keyLen, err := cggmp21.PaillierKeyLength(curve)
	require.NoError(t, err)
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards, err := trusteddealer.Deal(curve, accessStructure, keyLen, prng)
	require.NoError(t, err)
	require.Len(t, shards, 3)

	signAndVerify(t, curve, shards, hashset.NewComparable[sharing.ID](1, 3).Freeze())
}

// TestSigning_Threshold2Of3_DKG_P521 runs the auxiliary-information DKG on
// P-521, which samples moduli of cggmp21.PaillierKeyLength (3840) bits, and
// signs with the resulting shards.
func TestSigning_Threshold2Of3_DKG_P521(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards := doCGGMP21DKG(t, curve, accessStructure)
	require.Len(t, shards, 3)
	keyLen, err := cggmp21.PaillierKeyLength(curve)
	require.NoError(t, err)
	for _, shard := range shards {
		require.Equal(t, keyLen, shard.AuxInfo().PaillierSecretKey().PlaintextGroup().Modulus().TrueLen())
	}

	signAndVerify(t, curve, shards, hashset.NewComparable[sharing.ID](2, 3).Freeze())
}

func signAndVerify[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	t *testing.T,
	curve sigecdsa.Curve[P, B, S],
	shards map[sharing.ID]*cggmp21.Shard[P, B, S],
	signingQuorum ds.Set[sharing.ID],
) {
	t.Helper()

	suite, err := sigecdsa.NewSuite(curve, sha512.New)
	require.NoError(t, err)
	message := []byte("hello from cggmp21 threshold signing on P-521")
	ctxs := session_testutils.MakeRandomContexts(t, signingQuorum, pcg.NewRandomised())

	runners := make(map[sharing.ID]network.Runner[*signing.SignResult[P, B, S]])
	for id := range signingQuorum.Iter() {
		runner, err := signing.NewRunner(ctxs[id], suite, ntu.CBORRoundTrip(t, shards[id]), message, pcg.NewRandomised())
		require.NoError(t, err)
		runners[id] = runner
	}
	results, notifications := ntu.TestExecuteRunners(t, runners)
	require.Len(t, results, signingQuorum.Size())
	ntu.RequireRoundCompletedNotifications(t, notifications, signingQuorum, signing.ProtocolName, 4)

	partialSignatures := make(map[sharing.ID]*cggmp21.PartialSignature[P, B, S])
	for id, result := range results {
		require.NotNil(t, result)
		partialSignatures[id] = result.PartialSignature()
	}
	verifier, err := sigecdsa.NewVerifier(suite)
	require.NoError(t, err)
	for id := range signingQuorum.Iter() {
		signature, err := results[id].PartialSignatureCosigningAggregator().Aggregate(partialSignatures)
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(signature, shards[id].PublicKey(), message))
	}
}

func TestSigning_Threshold2Of3_DKG(t *testing.T) {
	t.Parallel()

	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards := doCGGMP21DKG(t, curve, accessStructure)
	require.Len(t, shards, 3)

	suite, err := sigecdsa.NewSuite(curve, sha256.New)
	require.NoError(t, err)
	message := []byte("hello from cggmp21 threshold signing via dkg")
	signingQuorum := hashset.NewComparable[sharing.ID](1, 2).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, signingQuorum, prng)

	runners := make(map[sharing.ID]network.Runner[*signing.SignResult[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]])
	for id := range signingQuorum.Iter() {
		shard, ok := shards[id]
		require.True(t, ok)
		runner, err := signing.NewRunner(ctxs[id], suite, ntu.CBORRoundTrip(t, shard), message, pcg.NewRandomised())
		require.NoError(t, err)
		runners[id] = runner
	}

	results, notifications := ntu.TestExecuteRunners(t, runners)
	require.Len(t, results, signingQuorum.Size())
	ntu.RequireRoundCompletedNotifications(t, notifications, signingQuorum, signing.ProtocolName, 4)

	verifier, err := sigecdsa.NewVerifier(suite)
	require.NoError(t, err)

	partialSignatures := make(map[sharing.ID]*cggmp21.PartialSignature[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	for id, result := range results {
		require.NotNil(t, result)
		require.NotNil(t, result.PartialSignature())
		require.NotNil(t, result.PartialSignatureCosigningAggregator())
		partialSignatures[id] = result.PartialSignature()
	}

	var expected *sigecdsa.Signature[*k256.Scalar]
	for id := range signingQuorum.Iter() {
		result, ok := results[id]
		require.True(t, ok)
		signature, err := result.PartialSignatureCosigningAggregator().Aggregate(partialSignatures)
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(signature, shards[1].PublicKey(), message))
		if expected == nil {
			expected = signature
		} else {
			require.True(t, expected.Equal(signature))
		}
	}

	var expectedTranscript []byte
	for id := range signingQuorum.Iter() {
		transcript, err := ctxs[id].Transcript().ExtractBytes("transcript consistency", 32)
		require.NoError(t, err)
		if expectedTranscript == nil {
			expectedTranscript = transcript
		} else {
			require.Equal(t, expectedTranscript, transcript)
		}
	}
}

func doCGGMP21DKG[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	t *testing.T,
	curve sigecdsa.Curve[P, B, S],
	accessStructure accessstructures.Monotone,
) map[sharing.ID]*cggmp21.Shard[P, B, S] {
	t.Helper()

	shareholders := accessStructure.Shareholders()
	baseCtxs := session_testutils.MakeRandomContexts(t, shareholders, pcg.NewRandomised())
	baseRunners := dkgtu.MakeGennaroDKGRunners(t, baseCtxs, accessStructure, fiatshamir.Name, curve)
	baseShards, baseNotifications := ntu.TestExecuteRunners(t, baseRunners)
	require.Len(t, baseShards, shareholders.Size())
	ntu.RequireRoundCompletedNotifications(t, baseNotifications, shareholders, gennaro.ProtocolName, 3)

	auxCtxs := session_testutils.MakeRandomContexts(t, shareholders, pcg.NewRandomised())
	auxRunners := make(map[sharing.ID]network.Runner[*cggmp21.Shard[P, B, S]])
	for id := range shareholders.Iter() {
		baseShard, ok := baseShards[id]
		require.True(t, ok)
		runner, err := auxdkg.NewRunner[P, B, S](auxCtxs[id], baseShard, baseprng.NewThreadSafeReader(pcg.NewRandomised()))
		require.NoError(t, err)
		auxRunners[id] = runner
	}

	shards, auxNotifications := ntu.TestExecuteRunners(t, auxRunners)
	require.Len(t, shards, shareholders.Size())
	ntu.RequireRoundCompletedNotifications(t, auxNotifications, shareholders, auxdkg.ProtocolName, 4)
	return shards
}

func TestAggregateOffline_Threshold2Of3(t *testing.T) {
	t.Parallel()

	prng := baseprng.NewThreadSafeReader(pcg.NewRandomised())
	curve := k256.NewCurve()
	keyLen := 2048
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards, err := trusteddealer.Deal(curve, accessStructure, keyLen, prng)
	require.NoError(t, err)
	require.Len(t, shards, 3)

	suite, err := sigecdsa.NewSuite(curve, sha256.New)
	require.NoError(t, err)
	message := []byte("hello from cggmp21 offline aggregation")
	signingIDs := []sharing.ID{1, 2}
	signingQuorum := hashset.NewComparable(signingIDs...).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, signingQuorum, prng)

	cosigners := make(map[sharing.ID]*signing.Cosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	for _, id := range signingIDs {
		shard, ok := shards[id]
		require.True(t, ok)
		cosigner, err := signing.NewCosigner(ctxs[id], suite, shard, pcg.NewRandomised())
		require.NoError(t, err)
		cosigners[id] = cosigner
	}
	participants := slices.Collect(maps.Values(cosigners))

	r1bOut := make(map[sharing.ID]*signing.Round1Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	r1uOut := make(map[sharing.ID]network.OutgoingUnicasts[*signing.Round1P2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], *signing.Cosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]])
	for _, id := range signingIDs {
		r1bOut[id], r1uOut[id], err = cosigners[id].Round1()
		require.NoError(t, err)
	}

	r2bIn := ntu.MapBroadcastO2I(t, participants, r1bOut)
	r2uIn := ntu.MapUnicastO2I(t, participants, r1uOut)
	r2bOut := make(map[sharing.ID]*signing.Round2Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	r2uOut := make(map[sharing.ID]network.OutgoingUnicasts[*signing.Round2P2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], *signing.Cosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]])
	for _, id := range signingIDs {
		r2bOut[id], r2uOut[id], err = cosigners[id].Round2(r2bIn[id], r2uIn[id])
		require.NoError(t, err)
	}

	r3bIn := ntu.MapBroadcastO2I(t, participants, r2bOut)
	r3uIn := ntu.MapUnicastO2I(t, participants, r2uOut)
	r3bOut := make(map[sharing.ID]*signing.Round3Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	for _, id := range signingIDs {
		r3bOut[id], err = cosigners[id].Round3(r3bIn[id], r3uIn[id])
		require.NoError(t, err)
	}

	r4bIn := ntu.MapBroadcastO2I(t, participants, r3bOut)
	partialSignatures := make(map[sharing.ID]*cggmp21.PartialSignature[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	for _, id := range signingIDs {
		var redAlert *signing.RedAlertParticipant[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
		partialSignatures[id], redAlert, err = cosigners[id].Round4(r4bIn[id], message)
		require.NoError(t, err)
		require.Nil(t, redAlert)
	}

	partialSignatures = map[sharing.ID]*cggmp21.PartialSignature[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]{
		1: ntu.CBORRoundTrip(t, partialSignatures[1]),
		2: ntu.CBORRoundTrip(t, partialSignatures[2]),
	}
	aggregator, err := signing.NewNonCosigningAggregator(curve)
	require.NoError(t, err)
	signature, err := aggregator.Aggregate(partialSignatures)
	require.NoError(t, err)

	verifier, err := sigecdsa.NewVerifier(suite)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(signature, shards[1].PublicKey(), message))
}

func TestSignerErrorHandling(t *testing.T) {
	t.Parallel()

	prng := baseprng.NewThreadSafeReader(pcg.NewRandomised())
	curve := k256.NewCurve()
	keyLen := 2048
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards, err := trusteddealer.Deal(curve, accessStructure, keyLen, prng)
	require.NoError(t, err)
	suite, err := sigecdsa.NewSuite(curve, sha256.New)
	require.NoError(t, err)
	signingQuorum := hashset.NewComparable[sharing.ID](1, 2).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, signingQuorum, prng)

	cosigner, err := signing.NewCosigner(ctxs[1], suite, shards[1], pcg.NewRandomised())
	require.NoError(t, err)

	_, _, err = cosigner.Round2(
		hashmap.NewComparable[sharing.ID, *signing.Round1Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]]().Freeze(),
		hashmap.NewComparable[sharing.ID, *signing.Round1P2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]]().Freeze(),
	)
	require.ErrorIs(t, err, cggmp21.ErrInvalidRound)

	_, _, err = cosigner.Round1()
	require.NoError(t, err)

	_, _, err = cosigner.Round2(
		hashmap.NewComparable[sharing.ID, *signing.Round1Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]]().Freeze(),
		hashmap.NewComparable[sharing.ID, *signing.Round1P2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]]().Freeze(),
	)
	require.Error(t, err)
	require.Contains(t, errs.HasTagAll(err, base.IdentifiableAbortPartyIDTag), sharing.ID(2))
}
