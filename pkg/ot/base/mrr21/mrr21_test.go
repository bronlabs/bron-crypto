package mrr21_test

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/base/mrr21"
)

const (
	senderID   sharing.ID = 1
	receiverID sharing.ID = 2
)

func twoPartyContexts(tb testing.TB, prng io.Reader) map[sharing.ID]*session.Context {
	tb.Helper()
	quorum := hashset.NewComparable[sharing.ID](senderID, receiverID).Freeze()
	return session_testutils.MakeRandomContexts(tb, quorum, prng)
}

func TestHappyPath(t *testing.T) {
	t.Parallel()
	t.Run("k256", func(t *testing.T) {
		t.Parallel()
		testHappyPath(t, k256.NewCurve(), 256)
	})
	t.Run("p256", func(t *testing.T) {
		t.Parallel()
		testHappyPath(t, p256.NewCurve(), 128)
	})
}

func testHappyPath[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[G, S], l int) {
	tb.Helper()
	prng := pcg.NewRandomised()
	ctxs := twoPartyContexts(tb, prng)
	sender, err := mrr21.NewSender(ctxs[senderID], group, l, prng)
	require.NoError(tb, err)
	receiver, err := mrr21.NewReceiver(ctxs[receiverID], group, l, prng)
	require.NoError(tb, err)

	choices := make(ot.Choices, l/8)
	_, err = io.ReadFull(prng, choices)
	require.NoError(tb, err)

	// Round 1, both sides at once: the messages do not depend on each other.
	senderMsg, err := sender.Round1()
	require.NoError(tb, err)
	receiverMsg, err := receiver.Round1(choices)
	require.NoError(tb, err)
	senderOut, err := sender.Round2(ntu.CBORRoundTrip(tb, receiverMsg))
	require.NoError(tb, err)
	receiverOut, err := receiver.Round2(ntu.CBORRoundTrip(tb, senderMsg))
	require.NoError(tb, err)

	require.Equal(tb, l, senderOut.L())
	require.Equal(tb, choices, receiverOut.Choices())
	pairs, chosen := senderOut.Messages(), receiverOut.Messages()
	for i := range l {
		ci := choices.Bit(i)
		require.Equal(tb, pairs[i][ci], chosen[i], "OT %d: receiver must hold the chosen message", i)
		require.NotEqual(tb, pairs[i][1-ci], chosen[i], "OT %d: receiver must not hold the other message", i)
	}

	senderTape, err := ctxs[senderID].Transcript().ExtractBytes("after-protocol", 32)
	require.NoError(tb, err)
	receiverTape, err := ctxs[receiverID].Transcript().ExtractBytes("after-protocol", 32)
	require.NoError(tb, err)
	require.Equal(tb, senderTape, receiverTape, "transcripts must stay consistent between the parties")
}

func TestValidation(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	const l = 16
	prng := pcg.NewRandomised()
	ctxs := twoPartyContexts(t, prng)
	sender, err := mrr21.NewSender(ctxs[senderID], curve, l, prng)
	require.NoError(t, err)
	receiver, err := mrr21.NewReceiver(ctxs[receiverID], curve, l, prng)
	require.NoError(t, err)

	_, err = mrr21.NewSender(ctxs[senderID], curve, mrr21.MaxBatch+8, prng)
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
	_, err = receiver.Round2(&mrr21.SenderRound1P2P[*k256.Point, *k256.Scalar]{Ms: nil})
	require.ErrorIs(t, err, ot.ErrRound, "round 2 before round 1")
	_, err = receiver.Round1(make(ot.Choices, l/8+1))
	require.ErrorIs(t, err, ot.ErrInvalidArgument)

	senderMsg, err := sender.Round1()
	require.NoError(t, err)
	receiverMsg, err := receiver.Round1(make(ot.Choices, l/8))
	require.NoError(t, err)
	require.ErrorIs(t, senderMsg.Validate(receiver, receiverID), ot.ErrValidation, "wrong origin")
	require.ErrorIs(t, receiverMsg.Validate(sender, senderID), ot.ErrValidation, "wrong origin")

	_, err = sender.Round2(&mrr21.ReceiverRound1P2P[*k256.Point, *k256.Scalar]{Phis: receiverMsg.Phis[:l-1]})
	require.ErrorIs(t, err, ot.ErrValidation, "too few POPFs")
	_, err = receiver.Round2(&mrr21.SenderRound1P2P[*k256.Point, *k256.Scalar]{Ms: curve.OpIdentity()})
	require.ErrorIs(t, err, ot.ErrValidation, "identity m_S")
	_, err = sender.Round2(nil)
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
}
