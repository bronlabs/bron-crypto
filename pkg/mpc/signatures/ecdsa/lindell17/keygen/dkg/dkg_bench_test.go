package dkg_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/dkg/trusteddealer"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/accessstructures/threshold"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17/keygen/dkg"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
)

// benchmarkKeyLen is a production-size modulus for both the Paillier key
// and the integer-commitment parameters.
const benchmarkKeyLen = 2048

type benchParticipant = dkg.Participant[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]

// BenchmarkDKG_K256_2of2 measures one party's work in a two-party DKG:
// round 1 (key generation and all proofs) and round 2 (verification of the
// peer's broadcast), per party.
func BenchmarkDKG_K256_2of2(b *testing.B) {
	curve := k256.NewCurve()
	shareholders := sharing.NewOrdinalShareholderSet(2)
	accessStructure, err := threshold.NewThresholdAccessStructure(2, shareholders)
	require.NoError(b, err)
	baseShards, err := trusteddealer.Deal(curve, accessStructure, pcg.NewRandomised())
	require.NoError(b, err)

	b.Run("Round1", func(b *testing.B) {
		for range b.N {
			b.StopTimer()
			contexts := session_testutils.MakeRandomContexts(b, shareholders, pcg.NewRandomised())
			baseShard, _ := baseShards.Get(1)
			participant, err := dkg.NewParticipant(contexts[1], baseShard, benchmarkKeyLen, curve, pcg.NewRandomised())
			require.NoError(b, err)
			b.StartTimer()
			_, err = participant.Round1()
			require.NoError(b, err)
		}
	})
	b.Run("Round2", func(b *testing.B) {
		for range b.N {
			b.StopTimer()
			contexts := session_testutils.MakeRandomContexts(b, shareholders, pcg.NewRandomised())
			participants := make(map[sharing.ID]*benchParticipant, 2)
			broadcasts := make(map[sharing.ID]*dkg.Round1Broadcast[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], 2)
			for id := range shareholders.Iter() {
				baseShard, _ := baseShards.Get(id)
				participants[id], err = dkg.NewParticipant(contexts[id], baseShard, benchmarkKeyLen, curve, pcg.NewRandomised())
				require.NoError(b, err)
				broadcasts[id], err = participants[id].Round1()
				require.NoError(b, err)
			}
			inputs := ntu.MapBroadcastO2I(b, slices.Collect(maps.Values(participants)), broadcasts)
			b.StartTimer()
			_, err = participants[1].Round2(inputs[1])
			require.NoError(b, err)
		}
	})
}
