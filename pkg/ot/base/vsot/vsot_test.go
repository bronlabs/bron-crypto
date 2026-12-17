package vsot_test

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/base/vsot"
)

const (
	senderID   sharing.ID = 1
	receiverID sharing.ID = 2
	l                     = 128
)

type (
	sender   = vsot.Sender[*k256.Point, *k256.Scalar]
	receiver = vsot.Receiver[*k256.Point, *k256.Scalar]
)

func newPair(tb testing.TB) (map[sharing.ID]*session.Context, *sender, *receiver, io.Reader) {
	tb.Helper()
	prng := pcg.NewRandomised()
	quorum := hashset.NewComparable[sharing.ID](senderID, receiverID).Freeze()
	ctxs := session_testutils.MakeRandomContexts(tb, quorum, prng)
	s, err := vsot.NewSender(ctxs[senderID], k256.NewCurve(), l, prng)
	require.NoError(tb, err)
	r, err := vsot.NewReceiver(ctxs[receiverID], k256.NewCurve(), l, prng)
	require.NoError(tb, err)
	return ctxs, s, r, prng
}

func TestHappyPath(t *testing.T) {
	t.Parallel()
	ctxs, s, r, prng := newPair(t)
	choices := make(ot.Choices, l/8)
	_, err := io.ReadFull(prng, choices)
	require.NoError(t, err)

	r1, err := s.Round1()
	require.NoError(t, err)
	r2, err := r.Round2(ntu.CBORRoundTrip(t, r1), choices)
	require.NoError(t, err)
	r3, err := s.Round3(ntu.CBORRoundTrip(t, r2))
	require.NoError(t, err)
	r4, err := r.Round4(ntu.CBORRoundTrip(t, r3))
	require.NoError(t, err)
	r5, senderOut, err := s.Round5(ntu.CBORRoundTrip(t, r4))
	require.NoError(t, err)
	receiverOut, err := r.Round6(ntu.CBORRoundTrip(t, r5))
	require.NoError(t, err)

	require.Equal(t, choices, receiverOut.Choices())
	pairs, chosen := senderOut.Messages(), receiverOut.Messages()
	for i := range l {
		ci := choices.Bit(i)
		require.Equal(t, pairs[i][ci], chosen[i], "OT %d: receiver must hold the chosen message", i)
		require.NotEqual(t, pairs[i][1-ci], chosen[i], "OT %d: receiver must not hold the other message", i)
	}

	senderTape, err := ctxs[senderID].Transcript().ExtractBytes("after-protocol", 32)
	require.NoError(t, err)
	receiverTape, err := ctxs[receiverID].Transcript().ExtractBytes("after-protocol", 32)
	require.NoError(t, err)
	require.Equal(t, senderTape, receiverTape, "transcripts must stay consistent between the parties")
}

func TestVerificationRejectsTampering(t *testing.T) {
	t.Parallel()
	_, s, r, _ := newPair(t)
	choices := make(ot.Choices, l/8)
	choices[0] = 0b1010_0101

	r1, err := s.Round1()
	require.NoError(t, err)
	r2, err := r.Round2(r1, choices)
	require.NoError(t, err)
	r3, err := s.Round3(r2)
	require.NoError(t, err)
	r4, err := r.Round4(r3)
	require.NoError(t, err)

	// A receiver that does not know its message cannot answer the commitment.
	tampered := &vsot.Round4P2P[*k256.Point, *k256.Scalar]{RhoPrime: make([][]byte, l)}
	copy(tampered.RhoPrime, r4.RhoPrime)
	tampered.RhoPrime[3] = append([]byte{}, r4.RhoPrime[3]...)
	tampered.RhoPrime[3][0] ^= 1
	_, _, err = s.Round5(tampered)
	require.ErrorIs(t, err, base.ErrAbort)
	require.Equal(t, []sharing.ID{receiverID}, base.GetMaliciousIdentities[sharing.ID](err))

	// A sender whose openings do not match its commitments is caught.
	r5, _, err := s.Round5(r4)
	require.NoError(t, err)
	r5.Digest1[7][0] ^= 1
	_, err = r.Round6(r5)
	require.ErrorIs(t, err, base.ErrAbort)
	require.Equal(t, []sharing.ID{senderID}, base.GetMaliciousIdentities[sharing.ID](err))
}

func TestValidation(t *testing.T) {
	t.Parallel()
	_, s, r, _ := newPair(t)
	_, err := vsot.NewSender(nil, k256.NewCurve(), l, pcg.NewRandomised())
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
	_, err = s.Round3(nil)
	require.ErrorIs(t, err, ot.ErrRound, "round 3 before round 1")

	r1, err := s.Round1()
	require.NoError(t, err)
	_, err = r.Round2(r1, make(ot.Choices, l/8+1))
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
	require.ErrorIs(t, r1.Validate(r, receiverID), ot.ErrValidation, "wrong origin")
	_, err = r.Round2(&vsot.Round1P2P[*k256.Point, *k256.Scalar]{BigB: k256.NewCurve().OpIdentity(), Proof: r1.Proof}, make(ot.Choices, l/8))
	require.ErrorIs(t, err, ot.ErrValidation, "identity B")

	// A proof that does not match B is an abort attributed to the sender; the
	// verification advances the transcript, so it needs a receiver of its own.
	_, _, other, _ := newPair(t)
	_, err = other.Round2(&vsot.Round1P2P[*k256.Point, *k256.Scalar]{BigB: k256.NewCurve().Generator(), Proof: r1.Proof}, make(ot.Choices, l/8))
	require.ErrorIs(t, err, base.ErrAbort, "proof for another B")

	r2, err := r.Round2(r1, make(ot.Choices, l/8))
	require.NoError(t, err)
	_, err = s.Round3(&vsot.Round2P2P[*k256.Point, *k256.Scalar]{BigA: r2.BigA[:l-1]})
	require.ErrorIs(t, err, ot.ErrValidation, "too few A_i")
	withB := append(append([]*k256.Point{}, r2.BigA[:l-1]...), r1.BigB)
	_, err = s.Round3(&vsot.Round2P2P[*k256.Point, *k256.Scalar]{BigA: withB})
	require.ErrorIs(t, err, base.ErrAbort, "A_i equal to B")
}
