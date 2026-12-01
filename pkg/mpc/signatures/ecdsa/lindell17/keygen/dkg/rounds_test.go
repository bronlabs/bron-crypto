package dkg_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/dkg/trusteddealer"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/cnf"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/dkg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/dkg/testutils"
)

func TestLindell17DKG_K256_2of3(t *testing.T) {
	t.Parallel()

	curve := k256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards := testutils.RunLindell17DKG(t, curve, accessStructure)
	require.Len(t, shards, shareholders.Size())
	for id, shard := range shards {
		require.NotNil(t, shard.PaillierSecretKey(), "shard %d", id)
		require.Equal(t, shareholders.Size()-1, shard.PaillierPublicKeys().Size(), "shard %d", id)
		require.Equal(t, shareholders.Size()-1, shard.EncryptedShares().Size(), "shard %d", id)
	}
}

func TestLindell17DKG_P256_2of2(t *testing.T) {
	t.Parallel()

	curve := p256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(2)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)

	shards := testutils.RunLindell17DKG(t, curve, accessStructure)
	require.Len(t, shards, shareholders.Size())
}

func TestLindell17DKG_K256_CNFEquivalent2of3(t *testing.T) {
	t.Parallel()

	curve := k256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(3)
	thresholdAccessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)
	accessStructure, err := cnf.ConvertToCNF(thresholdAccessStructure)
	require.NoError(t, err)

	shards := testutils.RunLindell17DKG(t, curve, accessStructure)
	require.Len(t, shards, shareholders.Size())
	for id, shard := range shards {
		require.Greater(t, len(shard.Share().Value()), 1, "CNF share for shareholder %d must be non-ideal", id)
		require.Equal(t, shareholders.Size()-1, shard.EncryptedShares().Size())
	}
}

func TestLindell17DKG_K256_3of3StoresNoUnqualifiedPairs(t *testing.T) {
	t.Parallel()

	curve := k256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(3, shareholders)
	require.NoError(t, err)

	shards := testutils.RunLindell17DKG(t, curve, accessStructure)
	require.Len(t, shards, shareholders.Size())
	for _, shard := range shards {
		require.Zero(t, shard.PaillierPublicKeys().Size())
		require.Zero(t, shard.EncryptedShares().Size())
	}
}

func TestNewParticipantRejectsPartialMSPQuorum(t *testing.T) {
	t.Parallel()

	curve := k256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(3)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(t, err)
	baseShards, err := trusteddealer.Deal(curve, accessStructure, pcg.NewRandomised())
	require.NoError(t, err)
	baseShard, ok := baseShards.Get(1)
	require.True(t, ok)

	partialQuorum := sharing.NewOrdinalShareholderSet(2)
	ctxs := session_testutils.MakeRandomContexts(t, partialQuorum, pcg.NewRandomised())
	_, err = dkg.NewParticipant(ctxs[1], baseShard, 1280, curve, pcg.NewRandomised())
	require.ErrorContains(t, err, "context quorum must equal the MSP shareholder set")
}
