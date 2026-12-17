package rvole_softspoken_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	rvole_softspoken "github.com/bronlabs/bron-crypto/pkg/mpc/rvole/softspoken"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/extension/softspoken"
)

func Test_HappyPath(t *testing.T) {
	t.Parallel()

	const L = 16
	prng := pcg.NewRandomised()

	curve := k256.NewCurve()
	suite, err := rvole_softspoken.NewSuite(L, curve)
	require.NoError(t, err)
	senderSeeds, receiverSeeds := generateSeeds(t, prng)

	const aliceId = 1
	const bobId = 2
	quorum := hashset.NewComparable[sharing.ID](aliceId, bobId).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, quorum, prng)

	alice, err := rvole_softspoken.NewAlice(ctxs[aliceId], suite, receiverSeeds, prng)
	require.NoError(t, err)

	bob, err := rvole_softspoken.NewBob(ctxs[bobId], suite, senderSeeds, prng)
	require.NoError(t, err)

	r1, b, err := bob.Round1()
	require.NoError(t, err)

	a := make([]*k256.Scalar, L)
	for i := range a {
		a[i], err = k256.NewScalarField().Random(prng)
		require.NoError(t, err)
	}
	r2, c, err := alice.Round2(ntu.CBORRoundTrip(t, r1), a)
	require.NoError(t, err)

	d, err := bob.Round3(ntu.CBORRoundTrip(t, r2))
	require.NoError(t, err)

	t.Run("a_i * b = c_i + d_i", func(t *testing.T) {
		t.Parallel()

		for i := range L {
			product := a[i].Mul(b)
			sum := c[i].Add(d[i])
			require.True(t, product.Equal(sum))
		}
	})

	t.Run("transcripts at the same state", func(t *testing.T) {
		t.Parallel()
		aliceBytes, err := ctxs[aliceId].Transcript().ExtractBytes("test", 32)
		require.NoError(t, err)
		bobBytes, err := ctxs[bobId].Transcript().ExtractBytes("test", 32)
		require.NoError(t, err)
		require.True(t, bytes.Equal(aliceBytes, bobBytes))
	})
}

func TestRound2ValidateAcceptsZeroCoordinates(t *testing.T) {
	t.Parallel()

	const L = 16
	prng := pcg.NewRandomised()

	curve := k256.NewCurve()
	suite, err := rvole_softspoken.NewSuite(L, curve)
	require.NoError(t, err)
	senderSeeds, receiverSeeds := generateSeeds(t, prng)

	const aliceID = 1
	const bobID = 2
	quorum := hashset.NewComparable[sharing.ID](aliceID, bobID).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, quorum, prng)

	alice, err := rvole_softspoken.NewAlice(ctxs[aliceID], suite, receiverSeeds, prng)
	require.NoError(t, err)
	bob, err := rvole_softspoken.NewBob(ctxs[bobID], suite, senderSeeds, prng)
	require.NoError(t, err)

	r1, _, err := bob.Round1()
	require.NoError(t, err)

	a := make([]*k256.Scalar, L)
	for i := range a {
		a[i], err = k256.NewScalarField().Random(prng)
		require.NoError(t, err)
	}
	r2, _, err := alice.Round2(ntu.CBORRoundTrip(t, r1), a)
	require.NoError(t, err)

	r2.ATilde[0][0] = k256.NewScalarField().Zero()
	r2.Eta[0] = k256.NewScalarField().Zero()

	err = ntu.CBORRoundTrip(t, r2).Validate(bob, aliceID)
	require.NoError(t, err)
}

// generateSeeds fabricates the outputs of κ base OTs with the roles reversed:
// Alice, the extension sender, gets the chosen seeds and Δ; Bob, the extension
// receiver, both seeds of every base OT.
func generateSeeds(tb testing.TB, prng io.Reader) (senderSeeds *ot.SenderOutput, receiverSeeds *ot.ReceiverOutput) {
	tb.Helper()
	choices := make(ot.Choices, softspoken.Kappa/8)
	_, err := io.ReadFull(prng, choices)
	require.NoError(tb, err)
	pairs := make([][2]ot.Block, softspoken.Kappa)
	chosen := make([]ot.Block, softspoken.Kappa)
	for i := range softspoken.Kappa {
		_, err := io.ReadFull(prng, pairs[i][0][:])
		require.NoError(tb, err)
		_, err = io.ReadFull(prng, pairs[i][1][:])
		require.NoError(tb, err)
		chosen[i] = pairs[i][choices.Bit(i)]
	}
	senderSeeds, err = ot.NewSenderOutput(pairs)
	require.NoError(tb, err)
	receiverSeeds, err = ot.NewReceiverOutput(choices, chosen)
	require.NoError(tb, err)

	return senderSeeds, receiverSeeds
}

func TestRound3RejectsTamperedMessage(t *testing.T) {
	t.Parallel()

	type message = rvole_softspoken.Round2P2P[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	one := k256.NewScalarField().One()
	tampers := map[string]func(*message){
		"mu":     func(r2 *message) { r2.Mu[0] ^= 1 },
		"aTilde": func(r2 *message) { r2.ATilde[0][0] = r2.ATilde[0][0].Add(one) },
		"eta":    func(r2 *message) { r2.Eta[0] = r2.Eta[0].Add(one) },
	}
	for name, tamper := range tampers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const L = 2
			prng := pcg.NewRandomised()
			suite, err := rvole_softspoken.NewSuite(L, k256.NewCurve())
			require.NoError(t, err)
			senderSeeds, receiverSeeds := generateSeeds(t, prng)

			const aliceID = 1
			const bobID = 2
			quorum := hashset.NewComparable[sharing.ID](aliceID, bobID).Freeze()
			ctxs := session_testutils.MakeRandomContexts(t, quorum, prng)
			alice, err := rvole_softspoken.NewAlice(ctxs[aliceID], suite, receiverSeeds, prng)
			require.NoError(t, err)
			bob, err := rvole_softspoken.NewBob(ctxs[bobID], suite, senderSeeds, prng)
			require.NoError(t, err)

			r1, _, err := bob.Round1()
			require.NoError(t, err)
			a := make([]*k256.Scalar, L)
			for i := range a {
				a[i], err = k256.NewScalarField().Random(prng)
				require.NoError(t, err)
			}
			r2, _, err := alice.Round2(ntu.CBORRoundTrip(t, r1), a)
			require.NoError(t, err)

			tamper(r2)
			_, err = bob.Round3(ntu.CBORRoundTrip(t, r2))
			require.ErrorIs(t, err, base.ErrAbort)
			require.Equal(t, []sharing.ID{aliceID}, base.GetMaliciousIdentities[sharing.ID](err), "attributed to Alice")
		})
	}
}

func TestRound2RejectsBadInput(t *testing.T) {
	t.Parallel()

	const L = 2
	prng := pcg.NewRandomised()
	suite, err := rvole_softspoken.NewSuite(L, k256.NewCurve())
	require.NoError(t, err)
	senderSeeds, receiverSeeds := generateSeeds(t, prng)
	quorum := hashset.NewComparable[sharing.ID](1, 2).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, quorum, prng)
	alice, err := rvole_softspoken.NewAlice(ctxs[1], suite, receiverSeeds, prng)
	require.NoError(t, err)
	bob, err := rvole_softspoken.NewBob(ctxs[2], suite, senderSeeds, prng)
	require.NoError(t, err)
	r1, _, err := bob.Round1()
	require.NoError(t, err)

	one := k256.NewScalarField().One()
	_, _, err = alice.Round2(r1, []*k256.Scalar{one})
	require.ErrorIs(t, err, rvole_softspoken.ErrValidation)
	_, _, err = alice.Round2(r1, []*k256.Scalar{one, nil})
	require.ErrorIs(t, err, rvole_softspoken.ErrValidation)

	// A rejected input must not have consumed the OT state.
	_, _, err = alice.Round2(r1, []*k256.Scalar{one, one})
	require.NoError(t, err)
}
