package signing_test

import (
	"bytes"
	"crypto"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p521"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/cnf"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/dkg/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/trusted_dealer"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/signing"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/proofs"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fischlin"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/randfischlin"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

var testAccessStructure = []int{2, 3}
var testHashFuncs = []crypto.Hash{crypto.SHA256, crypto.BLAKE2b_512}

func TestHappyPath(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("short mode signs only over shards from the DKG")
	}

	for _, total := range testAccessStructure {
		t.Run(fmt.Sprintf("total=%d", total), func(t *testing.T) {
			t.Parallel()
			for _, ch := range testHashFuncs {
				t.Run(fmt.Sprintf("hash func=%s", ch.String()), func(t *testing.T) {
					t.Parallel()
					hashFunc := ch.New
					t.Run("secp256k1", func(t *testing.T) {
						t.Parallel()
						curve := k256.NewCurve()
						suite, err := ecdsa.NewSuite(curve, hashFunc)
						require.NoError(t, err)
						testHappyPath(t, total, suite)
					})
					t.Run("P256", func(t *testing.T) {
						t.Parallel()
						curve := p256.NewCurve()
						suite, err := ecdsa.NewSuite(curve, hashFunc)
						require.NoError(t, err)
						testHappyPath(t, total, suite)
					})
					t.Run("P521", func(t *testing.T) {
						t.Parallel()
						curve := p521.NewCurve()
						suite, err := ecdsa.NewSuite(curve, hashFunc)
						require.NoError(t, err)
						testHappyPath(t, total, suite)
					})
				})
			}
		})
	}
}

func TestHappyPathWithDKG(t *testing.T) {
	t.Parallel()

	for _, total := range testAccessStructure {
		t.Run(fmt.Sprintf("total=%d", total), func(t *testing.T) {
			t.Parallel()
			if testing.Short() && total != 3 {
				t.Skip("short mode runs only the three-party DKG")
			}
			for _, ch := range testHashFuncs {
				t.Run(fmt.Sprintf("hash func=%s", ch.String()), func(t *testing.T) {
					t.Parallel()
					hashFunc := ch.New
					t.Run("secp256k1", func(t *testing.T) {
						t.Parallel()
						curve := k256.NewCurve()
						suite, err := ecdsa.NewSuite(curve, hashFunc)
						require.NoError(t, err)
						testHappyPathWithDKG(t, total, suite)
					})
					t.Run("P256", func(t *testing.T) {
						t.Parallel()
						if testing.Short() {
							t.Skip("short mode signs only on secp256k1 and P-521")
						}
						curve := p256.NewCurve()
						suite, err := ecdsa.NewSuite(curve, hashFunc)
						require.NoError(t, err)
						testHappyPathWithDKG(t, total, suite)
					})
					t.Run("P521", func(t *testing.T) {
						t.Parallel()
						curve := p521.NewCurve()
						suite, err := ecdsa.NewSuite(curve, hashFunc)
						require.NoError(t, err)
						testHappyPathWithDKG(t, total, suite)
					})
				})
			}
		})
	}
}

func TestHappyPathWithDKG_NonIdealCNF2Of3(t *testing.T) {
	t.Parallel()

	accessStructure, err := cnf.NewCNFAccessStructure(
		hashset.NewComparable[sharing.ID](1).Freeze(),
		hashset.NewComparable[sharing.ID](2).Freeze(),
		hashset.NewComparable[sharing.ID](3).Freeze(),
	)
	require.NoError(t, err)

	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, crypto.SHA256.New)
	require.NoError(t, err)
	shards := testutils.RunLindell17DKG(t, curve, accessStructure)
	require.False(t, shards[1].MSP().IsIdeal(), "CNF encoding of 2-of-3 must exercise multi-component shares")

	publicKey, err := ecdsa.NewPublicKey(shards[1].PublicKeyValue())
	require.NoError(t, err)
	testAllQualifiedPairs(t, suite, accessStructure, shards, publicKey)
}

func TestHappyPathNonIdealNonThresholdCNF(t *testing.T) {
	t.Parallel()

	// These are maximal unqualified sets. The resulting policy is genuinely
	// non-threshold: {1,4} is qualified, while the equally sized {1,2} is not.
	accessStructure, err := cnf.NewCNFAccessStructure(
		hashset.NewComparable[sharing.ID](1, 2).Freeze(),
		hashset.NewComparable[sharing.ID](2, 3).Freeze(),
		hashset.NewComparable[sharing.ID](3, 4).Freeze(),
	)
	require.NoError(t, err)
	require.True(t, accessStructure.IsQualified(1, 4))
	require.False(t, accessStructure.IsQualified(1, 2))

	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, crypto.SHA256.New)
	require.NoError(t, err)
	dealtShards, publicKey, err := trusted_dealer.DealRandom(curve, accessStructure, 1280, pcg.NewRandomised())
	require.NoError(t, err)

	shards := make(map[sharing.ID]*lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], dealtShards.Size())
	for id, shard := range dealtShards.Iter() {
		shards[id] = shard
	}
	require.False(t, shards[1].MSP().IsIdeal())
	require.Len(t, shards[1].Share().Value(), 2)
	require.Len(t, shards[4].Share().Value(), 2)

	// Both cosigners hold multiple MSP components, so this one signing flow
	// exercises local conversion on both sides and encrypted conversion for the
	// primary share.
	runSigning(t, suite, shards, publicKey, 1, 4)
}

func TestNewCosignerRejectsInexactTwoPartyContext(t *testing.T) {
	t.Parallel()

	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, crypto.SHA256.New)
	require.NoError(t, err)
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)
	shards, _, err := trusted_dealer.DealRandom(curve, accessStructure, 1280, prng)
	require.NoError(t, err)
	shard1, ok := shards.Get(1)
	require.True(t, ok)
	shard2, ok := shards.Get(2)
	require.True(t, ok)

	threePartyContexts := session_testutils.MakeRandomContexts(t, shareholders, prng)
	_, err = signing.NewPrimaryCosigner(threePartyContexts[1], suite, 2, shard1, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, signing.ErrInvalidArgument)

	twoPartyContexts := session_testutils.MakeRandomContexts(t, hashset.NewComparable[sharing.ID](1, 2).Freeze(), prng)
	_, err = signing.NewPrimaryCosigner(twoPartyContexts[1], suite, 3, shard1, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, signing.ErrInvalidArgument)

	_, err = signing.NewPrimaryCosigner(twoPartyContexts[1], suite, 1, shard2, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, signing.ErrInvalidArgument)

	missingPairMaterialShard := &lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]{
		BaseShard: shard2.BaseShard,
	}
	_, err = signing.NewSecondaryCosigner(twoPartyContexts[2], suite, 1, missingPairMaterialShard, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, signing.ErrInvalidArgument)

	malformedEncryptedShares := hashmap.NewComparable[sharing.ID, []*paillier.Ciphertext]()
	for id, ciphertexts := range shard2.EncryptedShares().Iter() {
		ciphertexts = slices.Clone(ciphertexts)
		if id == 1 {
			ciphertexts = append(ciphertexts, ciphertexts[0])
		}
		malformedEncryptedShares.Put(id, ciphertexts)
	}
	malformedAuxiliaryInfo, err := lindell17.NewAuxiliaryInfo(
		shard2.PaillierSecretKey(),
		shard2.CommitmentKey(),
		shard2.EncryptedShare(),
		shard2.PaillierPublicKeys(),
		shard2.CommitmentKeys(),
		malformedEncryptedShares.Freeze(),
	)
	require.NoError(t, err)
	malformedComponentCountShard := &lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]{
		BaseShard:     shard2.BaseShard,
		AuxiliaryInfo: *malformedAuxiliaryInfo,
	}
	malformedContexts := session_testutils.MakeRandomContexts(t, hashset.NewComparable[sharing.ID](1, 2).Freeze(), prng)
	_, err = signing.NewSecondaryCosigner(malformedContexts[2], suite, 1, malformedComponentCountShard, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, signing.ErrInvalidArgument)
}

func TestNewCosignerRequiresStraightLineCompiler(t *testing.T) {
	t.Parallel()

	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, crypto.SHA256.New)
	require.NoError(t, err)
	shareholders := sharing.NewOrdinalShareholderSet(2)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)
	shards, _, err := trusted_dealer.DealRandom(curve, accessStructure, 1280, prng)
	require.NoError(t, err)
	primaryShard, ok := shards.Get(1)
	require.True(t, ok)

	for _, niCompiler := range []compiler.Name{fischlin.Name, randfischlin.Name} {
		contexts := session_testutils.MakeRandomContexts(t, shareholders, prng)
		_, err = signing.NewPrimaryCosigner(contexts[1], suite, 2, primaryShard, niCompiler, pcg.NewRandomised())
		require.NoError(t, err)
	}

	contexts := session_testutils.MakeRandomContexts(t, shareholders, prng)
	_, err = signing.NewPrimaryCosigner(contexts[1], suite, 2, primaryShard, fiatshamir.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, signing.ErrInvalidArgument)
	require.Contains(t, fmt.Sprintf("%+v", err), "Lindell17 signing requires a straight-line extractable compiler")
}

func TestMessageToScalarRejectsNilSuite(t *testing.T) {
	t.Parallel()

	t.Run("K256", func(t *testing.T) {
		t.Parallel()

		_, err := signing.MessageToScalar[*k256.Point, *k256.BaseFieldElement, *k256.Scalar](nil, []byte("message"))
		require.ErrorIs(t, err, signing.ErrInvalidArgument)
	})
	t.Run("P256", func(t *testing.T) {
		t.Parallel()

		_, err := signing.MessageToScalar[*p256.Point, *p256.BaseFieldElement, *p256.Scalar](nil, []byte("message"))
		require.ErrorIs(t, err, signing.ErrInvalidArgument)
	})
}

func TestSigningRejectsNullNIZKProof(t *testing.T) {
	t.Parallel()

	t.Run("round 2", func(t *testing.T) {
		t.Parallel()

		primary, secondary := newK256FischlinCosigners(t)
		round1Output, err := primary.Round1()
		require.NoError(t, err)
		round2Output, err := secondary.Round2(round1Output)
		require.NoError(t, err)
		round2Output.BigR2Proof = []byte{0xf6}

		require.NotPanics(t, func() {
			_, err = primary.Round3(round2Output)
		})
		require.ErrorIs(t, err, proofs.ErrInvalidArgument)
		culprit, ok := errs.HasTag(err, base.IdentifiableAbortPartyIDTag)
		require.True(t, ok)
		require.Equal(t, sharing.ID(2), culprit)
	})

	t.Run("round 3", func(t *testing.T) {
		t.Parallel()

		primary, secondary := newK256FischlinCosigners(t)
		round1Output, err := primary.Round1()
		require.NoError(t, err)
		round2Output, err := secondary.Round2(round1Output)
		require.NoError(t, err)
		round3Output, err := primary.Round3(round2Output)
		require.NoError(t, err)
		bigR1Proof := slices.Clone(round3Output.BigR1Proof)
		round3Output.BigR1Proof = slices.Clone(round2Output.BigR2Proof)
		_, err = secondary.Round4(round3Output, []byte("committed-proof regression"))
		require.ErrorIs(t, err, commitments.ErrVerificationFailed)

		round3Output.BigR1Proof = bigR1Proof
		_, err = secondary.Round4(round3Output, []byte("valid-proof regression"))
		require.NoError(t, err)
	})
}

// TestPrimaryRejectsMalformedPartialSignature checks that the primary
// rejects a tampered round-4 message on the proof, attributing the failure
// to the secondary, before it decrypts anything.
func TestPrimaryRejectsMalformedPartialSignature(t *testing.T) {
	t.Parallel()

	message := []byte("partial signature proof")
	run := func(t *testing.T, tamper func(*signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])) error {
		t.Helper()
		primary, secondary := newK256FischlinCosigners(t)
		round1Output, err := primary.Round1()
		require.NoError(t, err)
		round2Output, err := secondary.Round2(round1Output)
		require.NoError(t, err)
		round3Output, err := primary.Round3(round2Output)
		require.NoError(t, err)
		round4Output, err := secondary.Round4(round3Output, message)
		require.NoError(t, err)
		tamper(round4Output)
		var round5Err error
		require.NotPanics(t, func() {
			_, round5Err = primary.Round5(round4Output, message)
		})
		return round5Err
	}

	t.Run("honest", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, run(t, func(*signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]) {}))
	})
	t.Run("null proof", func(t *testing.T) {
		t.Parallel()
		err := run(t, func(out *signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]) {
			out.Proof = []byte{0xf6}
		})
		require.ErrorIs(t, err, proofs.ErrInvalidArgument)
		requireAttributedToSecondary(t, err)
	})
	t.Run("missing proof", func(t *testing.T) {
		t.Parallel()
		err := run(t, func(out *signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]) {
			out.Proof = nil
		})
		require.ErrorIs(t, err, signing.ErrValidation)
		requireAttributedToSecondary(t, err)
	})
	t.Run("truncated proof", func(t *testing.T) {
		t.Parallel()
		err := run(t, func(out *signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]) {
			out.Proof = slices.Clone(out.Proof[:len(out.Proof)-1])
		})
		requireAttributedToSecondary(t, err)
	})
	t.Run("tampered ciphertext", func(t *testing.T) {
		t.Parallel()
		err := run(t, func(out *signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]) {
			publicKey, err := paillier.NewPublicKey(out.C3.Group())
			require.NoError(t, err)
			one, err := paillier.NewPlaintext(publicKey.PlaintextGroup().One())
			require.NoError(t, err)
			out.C3, err = publicKey.Shift(out.C3, one)
			require.NoError(t, err)
		})
		require.ErrorIs(t, err, proofs.ErrVerificationFailed)
		requireAttributedToSecondary(t, err)
	})
}

// TestPrimaryRejectsPartialSignatureForAnotherMessage checks that the
// partial-signature proof binds the message: a round-4 output produced for
// one message is rejected in round 5 for another, before anything is
// decrypted, with the failure attributed to the secondary.
func TestPrimaryRejectsPartialSignatureForAnotherMessage(t *testing.T) {
	t.Parallel()

	primary, secondary := newK256FischlinCosigners(t)
	round4Output := runToRound4(t, primary, secondary, []byte("signed message"))
	_, err := primary.Round5(round4Output, []byte("another message"))
	require.ErrorIs(t, err, proofs.ErrVerificationFailed)
	requireAttributedToSecondary(t, err)
}

// TestPrimaryRejectsPartialSignatureFromAnotherSession checks that the
// partial-signature proof binds the session: a round-4 output produced in a
// parallel session on the same shards, for the same message, is rejected by
// the primary of the other session, before anything is decrypted. Both the
// session identifier and R2 differ between the two sessions, while the
// ciphertext passes the group-membership check because the Paillier key is
// the same.
func TestPrimaryRejectsPartialSignatureFromAnotherSession(t *testing.T) {
	t.Parallel()

	message := []byte("same message in both sessions")
	shards := newK256TwoOfTwoShards(t, 1280)
	primary, secondary := newK256FischlinSession(t, shards)
	otherPrimary, otherSecondary := newK256FischlinSession(t, shards)
	round4Output := runToRound4(t, primary, secondary, message)
	otherRound4Output := runToRound4(t, otherPrimary, otherSecondary, message)

	_, err := primary.Round5(otherRound4Output, message)
	require.ErrorIs(t, err, proofs.ErrVerificationFailed)
	requireAttributedToSecondary(t, err)

	// The rejection is down to the swapped output: the primary still accepts
	// the output of its own session.
	_, err = primary.Round5(round4Output, message)
	require.NoError(t, err)
}

// TestNewCosignerRejectsPaillierModulusBelowComponentBound checks that both
// constructors size the Paillier modulus bound by the primary's component
// count: a 1060-bit modulus clears the bound of a one-component share, about
// 2^1058, but not the fourfold bound of a four-component share.
func TestNewCosignerRejectsPaillierModulusBelowComponentBound(t *testing.T) {
	t.Parallel()

	const keyLen = 1060
	newK256FischlinSession(t, newK256TwoOfTwoShards(t, keyLen))

	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, crypto.SHA256.New)
	require.NoError(t, err)
	twoOfFive, err := threshold.NewThresholdAccessStructure(2, sharing.NewOrdinalShareholderSet(5))
	require.NoError(t, err)
	accessStructure, err := cnf.ConvertToCNF(twoOfFive)
	require.NoError(t, err)
	shards, _, err := trusted_dealer.DealRandom(curve, accessStructure, 1280, prng)
	require.NoError(t, err)
	primaryShard, ok := shards.Get(1)
	require.True(t, ok)
	require.Len(t, primaryShard.Share().Value(), 4)
	secondaryShard, ok := shards.Get(2)
	require.True(t, ok)

	// Re-key the primary with a keyLen-bit modulus and re-encrypt its four
	// components under it, in both parties' shards.
	smallSecretKey, err := paillier.SampleSecretKey(keyLen, prng)
	require.NoError(t, err)
	smallCiphertexts := make([]*paillier.Ciphertext, len(primaryShard.Share().Value()))
	for i, component := range primaryShard.Share().Value() {
		smallCiphertexts[i] = encryptScalar(t, component, smallSecretKey.Public(), prng)
	}
	primaryAuxiliaryInfo, err := lindell17.NewAuxiliaryInfo(
		smallSecretKey,
		primaryShard.CommitmentKey(),
		smallCiphertexts,
		primaryShard.PaillierPublicKeys(),
		primaryShard.CommitmentKeys(),
		primaryShard.EncryptedShares(),
	)
	require.NoError(t, err)
	rekeyedPrimaryShard, err := lindell17.NewShard(&primaryShard.BaseShard, primaryAuxiliaryInfo)
	require.NoError(t, err)

	publicKeys := hashmap.NewComparable[sharing.ID, *paillier.PublicKey]()
	for id, publicKey := range secondaryShard.PaillierPublicKeys().Iter() {
		publicKeys.Put(id, publicKey)
	}
	publicKeys.Put(1, smallSecretKey.Public())
	encryptedShares := hashmap.NewComparable[sharing.ID, []*paillier.Ciphertext]()
	for id, ciphertexts := range secondaryShard.EncryptedShares().Iter() {
		encryptedShares.Put(id, ciphertexts)
	}
	encryptedShares.Put(1, smallCiphertexts)
	secondaryAuxiliaryInfo, err := lindell17.NewAuxiliaryInfo(
		secondaryShard.PaillierSecretKey(),
		secondaryShard.CommitmentKey(),
		secondaryShard.EncryptedShare(),
		publicKeys.Freeze(),
		secondaryShard.CommitmentKeys(),
		encryptedShares.Freeze(),
	)
	require.NoError(t, err)
	rekeyedSecondaryShard, err := lindell17.NewShard(&secondaryShard.BaseShard, secondaryAuxiliaryInfo)
	require.NoError(t, err)

	contexts := session_testutils.MakeRandomContexts(t, hashset.NewComparable[sharing.ID](1, 2).Freeze(), prng)
	_, err = signing.NewPrimaryCosigner(contexts[1], suite, 2, rekeyedPrimaryShard, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, proofs.ErrValidationFailed)
	require.Contains(t, fmt.Sprintf("%+v", err), "primary Paillier modulus is too small")
	_, err = signing.NewSecondaryCosigner(contexts[2], suite, 1, rekeyedSecondaryShard, fischlin.Name, pcg.NewRandomised())
	require.ErrorIs(t, err, proofs.ErrValidationFailed)
	require.Contains(t, fmt.Sprintf("%+v", err), "primary Paillier modulus is too small")
}

// requireAttributedToSecondary checks that err carries an identifiable-abort
// tag naming shareholder 2, the secondary of the two-party fixtures.
func requireAttributedToSecondary(tb testing.TB, err error) {
	tb.Helper()
	require.Error(tb, err)
	culprit, ok := errs.HasTag(err, base.IdentifiableAbortPartyIDTag)
	require.True(tb, ok)
	require.Equal(tb, sharing.ID(2), culprit)
}

// runToRound4 drives an honest session up to the secondary's round-4 output
// for message.
func runToRound4(
	tb testing.TB,
	primary *signing.PrimaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar],
	secondary *signing.SecondaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar],
	message []byte,
) *signing.Round4OutputP2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar] {
	tb.Helper()
	round1Output, err := primary.Round1()
	require.NoError(tb, err)
	round2Output, err := secondary.Round2(round1Output)
	require.NoError(tb, err)
	round3Output, err := primary.Round3(round2Output)
	require.NoError(tb, err)
	round4Output, err := secondary.Round4(round3Output, message)
	require.NoError(tb, err)
	return round4Output
}

// encryptScalar encrypts a share component under publicKey the way the
// trusted dealer does.
func encryptScalar(tb testing.TB, value *k256.Scalar, publicKey *paillier.PublicKey, prng io.Reader) *paillier.Ciphertext {
	tb.Helper()
	valueNat, err := num.N().FromBytes(value.Bytes())
	require.NoError(tb, err)
	plaintext, err := paillier.NewPlaintextFromNat(valueNat, publicKey.PlaintextGroup().Modulus())
	require.NoError(tb, err)
	nonce, err := publicKey.SampleNonce(prng)
	require.NoError(tb, err)
	ciphertext, err := publicKey.EncryptWithNonce(plaintext, nonce)
	require.NoError(tb, err)
	return ciphertext
}

func newK256FischlinCosigners(tb testing.TB) (
	*signing.PrimaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar],
	*signing.SecondaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar],
) {
	tb.Helper()

	return newK256FischlinSession(tb, newK256TwoOfTwoShards(tb, 1280))
}

// newK256TwoOfTwoShards deals a fresh 2-of-2 key over secp256k1 with
// keyLen-bit Paillier moduli.
func newK256TwoOfTwoShards(tb testing.TB, keyLen uint) ds.Map[sharing.ID, *lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]] {
	tb.Helper()

	accessStructure, err := threshold.NewThresholdAccessStructure(2, sharing.NewOrdinalShareholderSet(2))
	require.NoError(tb, err)
	shards, _, err := trusted_dealer.DealRandom(k256.NewCurve(), accessStructure, keyLen, pcg.NewRandomised())
	require.NoError(tb, err)
	return shards
}

// newK256FischlinSession starts a fresh signing session on shards, with
// shareholder 1 as the primary and shareholder 2 as the secondary.
func newK256FischlinSession(tb testing.TB, shards ds.Map[sharing.ID, *lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]]) (
	*signing.PrimaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar],
	*signing.SecondaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar],
) {
	tb.Helper()

	suite, err := ecdsa.NewSuite(k256.NewCurve(), crypto.SHA256.New)
	require.NoError(tb, err)
	primaryShard, ok := shards.Get(1)
	require.True(tb, ok)
	secondaryShard, ok := shards.Get(2)
	require.True(tb, ok)
	contexts := session_testutils.MakeRandomContexts(tb, sharing.NewOrdinalShareholderSet(2), pcg.NewRandomised())
	primary, err := signing.NewPrimaryCosigner(contexts[1], suite, 2, primaryShard, fischlin.Name, pcg.NewRandomised())
	require.NoError(tb, err)
	secondary, err := signing.NewSecondaryCosigner(contexts[2], suite, 1, secondaryShard, fischlin.Name, pcg.NewRandomised())
	require.NoError(tb, err)
	return primary, secondary
}

func testHappyPath[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](t *testing.T, total int, suite *ecdsa.Suite[P, B, S]) {
	t.Helper()

	prng := pcg.NewRandomised()
	shareholders := sharing.NewOrdinalShareholderSet(uint(total))
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)
	shards, publicKey, err := trusted_dealer.DealRandom(suite.Curve(), accessStructure, base.IFCKeyLength, prng)
	require.NoError(t, err)

	nativeShards := make(map[sharing.ID]*lindell17.Shard[P, B, S], shards.Size())
	for id, shard := range shards.Iter() {
		nativeShards[id] = shard
	}
	testAllQualifiedPairs(t, suite, accessStructure, nativeShards, publicKey)
}

func testHappyPathWithDKG[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](tb testing.TB, total int, suite *ecdsa.Suite[P, B, S]) {
	tb.Helper()

	shareholders := sharing.NewOrdinalShareholderSet(uint(total))
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(tb, err)
	shards := testutils.RunLindell17DKG(tb, suite.Curve(), accessStructure)
	publicKey, err := ecdsa.NewPublicKey(shards[shareholders.List()[0]].PublicKeyValue())
	require.NoError(tb, err)
	testAllQualifiedPairs(tb, suite, accessStructure, shards, publicKey)
}

func testAllQualifiedPairs[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	tb testing.TB,
	suite *ecdsa.Suite[P, B, S],
	accessStructure accessstructures.Monotone,
	shards map[sharing.ID]*lindell17.Shard[P, B, S],
	publicKey *ecdsa.PublicKey[P, B, S],
) {
	tb.Helper()

	for pair := range sliceutils.Combinations(accessStructure.Shareholders().List(), 2) {
		if !accessStructure.IsQualified(pair...) {
			continue
		}
		for _, roles := range [][2]sharing.ID{{pair[0], pair[1]}, {pair[1], pair[0]}} {
			runSigning(tb, suite, shards, publicKey, roles[0], roles[1])
		}
	}
}

func runSigning[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	tb testing.TB,
	suite *ecdsa.Suite[P, B, S],
	shards map[sharing.ID]*lindell17.Shard[P, B, S],
	publicKey *ecdsa.PublicKey[P, B, S],
	primaryID, secondaryID sharing.ID,
) {
	tb.Helper()

	primaryShard, ok := shards[primaryID]
	require.True(tb, ok)
	secondaryShard, ok := shards[secondaryID]
	require.True(tb, ok)
	encryptedPrimaryShares, ok := secondaryShard.EncryptedShares().Get(primaryID)
	require.True(tb, ok, "secondary=%d has no encrypted pair share for primary=%d", secondaryID, primaryID)
	require.Len(tb, encryptedPrimaryShares, len(primaryShard.Share().Value()))

	prng := pcg.NewRandomised()
	ctxs := session_testutils.MakeRandomContexts(tb, hashset.NewComparable(primaryID, secondaryID).Freeze(), prng)
	primaryCosigner, err := signing.NewPrimaryCosigner(ctxs[primaryID], suite, secondaryID, primaryShard, fischlin.Name, pcg.NewRandomised())
	require.NoError(tb, err, "primary=%d secondary=%d", primaryID, secondaryID)
	secondaryCosigner, err := signing.NewSecondaryCosigner(ctxs[secondaryID], suite, primaryID, secondaryShard, fischlin.Name, pcg.NewRandomised())
	require.NoError(tb, err, "primary=%d secondary=%d", primaryID, secondaryID)

	message := []byte(fmt.Sprintf("hello world from primary %d to secondary %d", primaryID, secondaryID))
	r1, err := primaryCosigner.Round1()
	require.NoError(tb, err)
	r2, err := secondaryCosigner.Round2(ntu.CBORRoundTrip(tb, r1))
	require.NoError(tb, err)
	r3, err := primaryCosigner.Round3(ntu.CBORRoundTrip(tb, r2))
	require.NoError(tb, err)
	r4, err := secondaryCosigner.Round4(ntu.CBORRoundTrip(tb, r3), message)
	require.NoError(tb, err)
	signature, err := primaryCosigner.Round5(ntu.CBORRoundTrip(tb, r4), message)
	require.NoError(tb, err)

	verifier, err := ecdsa.NewVerifier(suite)
	require.NoError(tb, err)
	err = verifier.Verify(ntu.CBORRoundTrip(tb, signature), publicKey, message)
	require.NoError(tb, err, "primary=%d secondary=%d", primaryID, secondaryID)

	primaryTapeCheck, err := ctxs[primaryID].Transcript().ExtractBytes("test", 32)
	require.NoError(tb, err)
	secondaryTapeCheck, err := ctxs[secondaryID].Transcript().ExtractBytes("test", 32)
	require.NoError(tb, err)
	require.True(tb, bytes.Equal(primaryTapeCheck, secondaryTapeCheck))
}
