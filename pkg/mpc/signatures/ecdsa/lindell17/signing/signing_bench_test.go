package signing_test

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/trusted_dealer"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/signing"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fischlin"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

// benchmarkKeyLen is a production-size modulus for both the Paillier key
// and the integer-commitment parameters.
const benchmarkKeyLen = 2048

type (
	benchShard     = *lindell17.Shard[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	benchPrimary   = *signing.PrimaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	benchSecondary = *signing.SecondaryCosigner[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
)

func benchCosigners(b *testing.B, suite *ecdsa.Suite[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], primaryShard, secondaryShard benchShard) (benchPrimary, benchSecondary) {
	b.Helper()
	contexts := session_testutils.MakeRandomContexts(b, hashset.NewComparable[sharing.ID](1, 2).Freeze(), pcg.NewRandomised())
	primary, err := signing.NewPrimaryCosigner(contexts[1], suite, 2, primaryShard, fischlin.Name, pcg.NewRandomised())
	require.NoError(b, err)
	secondary, err := signing.NewSecondaryCosigner(contexts[2], suite, 1, secondaryShard, fischlin.Name, pcg.NewRandomised())
	require.NoError(b, err)
	return primary, secondary
}

// BenchmarkSigning_K256_2of2 measures the two rounds that changed: the
// secondary's round 4 (encrypted partial signature and its proof) and the
// primary's round 5 (proof verification, decryption and signature check),
// plus a full five-round signing for reference.
func BenchmarkSigning_K256_2of2(b *testing.B) {
	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, crypto.SHA256.New)
	require.NoError(b, err)
	shareholders := sharing.NewOrdinalShareholderSet(2)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(b, err)
	shards, _, err := trusted_dealer.DealRandom(curve, accessStructure, benchmarkKeyLen, pcg.NewRandomised())
	require.NoError(b, err)
	primaryShard, _ := shards.Get(1)
	secondaryShard, _ := shards.Get(2)
	message := []byte("benchmark message")

	b.Run("Round4", func(b *testing.B) {
		for range b.N {
			b.StopTimer()
			primary, secondary := benchCosigners(b, suite, primaryShard, secondaryShard)
			r1, err := primary.Round1()
			require.NoError(b, err)
			r2, err := secondary.Round2(r1)
			require.NoError(b, err)
			r3, err := primary.Round3(r2)
			require.NoError(b, err)
			b.StartTimer()
			_, err = secondary.Round4(r3, message)
			require.NoError(b, err)
		}
	})
	b.Run("Round5", func(b *testing.B) {
		for range b.N {
			b.StopTimer()
			primary, secondary := benchCosigners(b, suite, primaryShard, secondaryShard)
			r1, err := primary.Round1()
			require.NoError(b, err)
			r2, err := secondary.Round2(r1)
			require.NoError(b, err)
			r3, err := primary.Round3(r2)
			require.NoError(b, err)
			r4, err := secondary.Round4(r3, message)
			require.NoError(b, err)
			b.StartTimer()
			_, err = primary.Round5(r4, message)
			require.NoError(b, err)
		}
	})
	b.Run("Full", func(b *testing.B) {
		for range b.N {
			b.StopTimer()
			primary, secondary := benchCosigners(b, suite, primaryShard, secondaryShard)
			b.StartTimer()
			r1, err := primary.Round1()
			require.NoError(b, err)
			r2, err := secondary.Round2(r1)
			require.NoError(b, err)
			r3, err := primary.Round3(r2)
			require.NoError(b, err)
			r4, err := secondary.Round4(r3, message)
			require.NoError(b, err)
			_, err = primary.Round5(r4, message)
			require.NoError(b, err)
		}
	})
}
