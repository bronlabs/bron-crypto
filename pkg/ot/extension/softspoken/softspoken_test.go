package softspoken_test

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	ntu "github.com/bronlabs/bron-crypto/pkg/network/testutils"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/base/mrr21"
	"github.com/bronlabs/bron-crypto/pkg/ot/extension/softspoken"
)

const (
	extSenderID   sharing.ID = 1
	extReceiverID sharing.ID = 2
)

func twoPartyContexts(tb testing.TB, prng io.Reader) map[sharing.ID]*session.Context {
	tb.Helper()
	quorum := hashset.NewComparable[sharing.ID](extSenderID, extReceiverID).Freeze()
	return session_testutils.MakeRandomContexts(tb, quorum, prng)
}

func randomBytes(tb testing.TB, prng io.Reader, n int) []byte {
	tb.Helper()
	out := make([]byte, n)
	_, err := io.ReadFull(prng, out)
	require.NoError(tb, err)
	return out
}

// syntheticBaseOTs fabricates the outputs of k base OTs with the roles
// reversed: the extension sender gets Δ and the seeds it selects, the
// extension receiver both seeds of every base OT.
func syntheticBaseOTs(tb testing.TB, prng io.Reader, k int) (*ot.ReceiverOutput, *ot.SenderOutput) {
	tb.Helper()
	pairs := make([][2]ot.Block, k)
	chosen := make([]ot.Block, k)
	delta := ot.Choices(randomBytes(tb, prng, k/8))
	for i := range k {
		copy(pairs[i][0][:], randomBytes(tb, prng, ot.BlockBytes))
		copy(pairs[i][1][:], randomBytes(tb, prng, ot.BlockBytes))
		chosen[i] = pairs[i][delta.Bit(i)]
	}
	baseReceiverOut, err := ot.NewReceiverOutput(delta, chosen)
	require.NoError(tb, err)
	baseSenderOut, err := ot.NewSenderOutput(pairs)
	require.NoError(tb, err)
	return baseReceiverOut, baseSenderOut
}

// fixture builds fresh contexts, base OTs and participants for one test.
func fixture(tb testing.TB) (map[sharing.ID]*session.Context, *softspoken.Sender, *softspoken.Receiver) {
	tb.Helper()
	prng := pcg.NewRandomised()
	ctxs := twoPartyContexts(tb, prng)
	baseReceiverOut, baseSenderOut := syntheticBaseOTs(tb, prng, softspoken.Kappa)
	s, err := softspoken.NewSender(ctxs[extSenderID], baseReceiverOut)
	require.NoError(tb, err)
	r, err := softspoken.NewReceiver(ctxs[extReceiverID], baseSenderOut, prng)
	require.NoError(tb, err)
	return ctxs, s, r
}

// checkRandomOT verifies the random OT relation and that both transcripts
// ended in the same state.
func checkRandomOT(tb testing.TB, ctxs map[sharing.ID]*session.Context, l int, senderOut *ot.SenderOutput, receiverOut *ot.ReceiverOutput) {
	tb.Helper()
	require.Equal(tb, l, senderOut.L())
	require.Equal(tb, l, receiverOut.L())
	choices := receiverOut.Choices()
	for j := range l {
		cj := choices.Bit(j)
		require.Equal(tb, senderOut.Messages()[j][cj], receiverOut.Messages()[j], "OT %d", j)
		require.NotEqual(tb, senderOut.Messages()[j][1-cj], receiverOut.Messages()[j], "OT %d", j)
	}
	senderTape, err := ctxs[extSenderID].Transcript().ExtractBytes("after", 32)
	require.NoError(tb, err)
	receiverTape, err := ctxs[extReceiverID].Transcript().ExtractBytes("after", 32)
	require.NoError(tb, err)
	require.Equal(tb, senderTape, receiverTape, "transcripts must stay consistent")
}

func TestExtend_SyntheticBaseOTs(t *testing.T) {
	t.Parallel()
	ctxs, s, r := fixture(t)

	var previous *ot.SenderOutput
	for _, l := range []int{512, 128} {
		receiverOut, extend, err := r.Extend(l)
		require.NoError(t, err)
		senderOut, err := s.Extend(ntu.CBORRoundTrip(t, extend))
		require.NoError(t, err)
		checkRandomOT(t, ctxs, l, senderOut, receiverOut)
		if previous != nil {
			require.NotEqual(t, previous.Messages()[0], senderOut.Messages()[0], "later extensions give fresh OTs")
		}
		previous = senderOut
	}
}

func TestExtend_OnMRR21BaseOTs(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	ctxs := twoPartyContexts(t, prng)
	curve := k256.NewCurve()

	// Roles reversed: the extension sender is the base-OT receiver.
	baseReceiver, err := mrr21.NewReceiver(ctxs[extSenderID], curve, softspoken.Kappa, prng)
	require.NoError(t, err)
	baseSender, err := mrr21.NewSender(ctxs[extReceiverID], curve, softspoken.Kappa, prng)
	require.NoError(t, err)
	baseSenderMsg, err := baseSender.Round1()
	require.NoError(t, err)
	baseReceiverMsg, err := baseReceiver.Round1(randomBytes(t, prng, softspoken.Kappa/8))
	require.NoError(t, err)
	baseSenderOut, err := baseSender.Round2(ntu.CBORRoundTrip(t, baseReceiverMsg))
	require.NoError(t, err)
	baseReceiverOut, err := baseReceiver.Round2(ntu.CBORRoundTrip(t, baseSenderMsg))
	require.NoError(t, err)

	s, err := softspoken.NewSender(ctxs[extSenderID], baseReceiverOut)
	require.NoError(t, err)
	r, err := softspoken.NewReceiver(ctxs[extReceiverID], baseSenderOut, prng)
	require.NoError(t, err)

	const l = 256
	receiverOut, extend, err := r.Extend(l)
	require.NoError(t, err)
	senderOut, err := s.Extend(ntu.CBORRoundTrip(t, extend))
	require.NoError(t, err)
	checkRandomOT(t, ctxs, l, senderOut, receiverOut)
}

func TestConsistencyCheckRejectsTampering(t *testing.T) {
	t.Parallel()
	one := bf128.NewField().One()
	for name, tamper := range map[string]func(*softspoken.RoundExtendP2P){
		"x response": func(m *softspoken.RoundExtendP2P) { m.XResponse = m.XResponse.Add(one) },
		"t response": func(m *softspoken.RoundExtendP2P) { m.TResponse[5] = m.TResponse[5].Add(one) },
		// Flipping a bit of every column changes q_i wherever Δ_i = 1, so the
		// check fails unless Δ = 0, which has probability 2^-128.
		"columns": func(m *softspoken.RoundExtendP2P) {
			for i := range m.U {
				m.U[i][0] ^= 1
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, s, r := fixture(t)
			_, extend, err := r.Extend(256)
			require.NoError(t, err)
			tamper(extend)
			_, err = s.Extend(extend)
			require.ErrorIs(t, err, base.ErrAbort)
			require.Equal(t, []sharing.ID{extReceiverID}, base.GetMaliciousIdentities[sharing.ID](err))

			// The sender's PRGs and transcript have moved past the receiver's,
			// so it refuses to continue, even with a fresh valid message.
			_, fresh, err := r.Extend(256)
			require.NoError(t, err)
			_, err = s.Extend(fresh)
			require.ErrorIs(t, err, ot.ErrRound)
		})
	}
}

func TestValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	ctxs := twoPartyContexts(t, prng)
	baseReceiverOut, baseSenderOut := syntheticBaseOTs(t, prng, softspoken.Kappa)
	_, err := softspoken.NewReceiver(ctxs[extReceiverID], baseSenderOut, nil)
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
	_, err = softspoken.NewSender(ctxs[extSenderID], nil)
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
	fewReceiverOut, fewSenderOut := syntheticBaseOTs(t, prng, 64)
	_, err = softspoken.NewSender(ctxs[extSenderID], fewReceiverOut)
	require.ErrorIs(t, err, ot.ErrInvalidArgument, "κ is fixed to 128")
	_, err = softspoken.NewReceiver(ctxs[extReceiverID], fewSenderOut, prng)
	require.ErrorIs(t, err, ot.ErrInvalidArgument)

	s, err := softspoken.NewSender(ctxs[extSenderID], baseReceiverOut)
	require.NoError(t, err)
	r, err := softspoken.NewReceiver(ctxs[extReceiverID], baseSenderOut, prng)
	require.NoError(t, err)
	for _, l := range []int{0, 64, 100, -128, softspoken.MaxExtension + 128} {
		_, _, err = r.Extend(l)
		require.ErrorIs(t, err, ot.ErrInvalidArgument, "l = %d", l)
	}

	_, extend, err := r.Extend(256)
	require.NoError(t, err)
	require.ErrorIs(t, extend.Validate(s, extSenderID), ot.ErrValidation, "wrong origin")
	require.NoError(t, extend.Validate(s, extReceiverID))
	_, err = s.Extend(nil)
	require.ErrorIs(t, err, ot.ErrInvalidArgument)
	_, err = s.Extend(&softspoken.RoundExtendP2P{U: extend.U[:softspoken.Kappa-1], XResponse: extend.XResponse, TResponse: extend.TResponse})
	require.ErrorIs(t, err, ot.ErrValidation, "too few columns")
	_, err = s.Extend(&softspoken.RoundExtendP2P{U: extend.U, XResponse: extend.XResponse, TResponse: extend.TResponse[:softspoken.Kappa-1]})
	require.ErrorIs(t, err, ot.ErrValidation, "too few responses")
	short := make([][]byte, softspoken.Kappa)
	for i := range short {
		short[i] = make([]byte, 16) // ℓ' = 128 < 2·σ
	}
	_, err = s.Extend(&softspoken.RoundExtendP2P{U: short, XResponse: extend.XResponse, TResponse: extend.TResponse})
	require.ErrorIs(t, err, ot.ErrValidation, "too short columns")

	// A validation failure leaves the sender usable.
	_, err = s.Extend(ntu.CBORRoundTrip(t, extend))
	require.NoError(t, err)
}
