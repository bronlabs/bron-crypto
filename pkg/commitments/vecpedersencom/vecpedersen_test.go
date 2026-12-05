package vecpedersencom_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

func randomScalars(t *testing.T, n int) []*k256.Scalar {
	t.Helper()
	prng := pcg.NewRandomised()
	field := k256.NewCurve().ScalarField()
	out := make([]*k256.Scalar, n)
	for i := range n {
		var err error
		out[i], err = field.Random(prng)
		require.NoError(t, err)
	}
	return out
}

func TestNewCommitmentKeyUnchecked(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	prng := pcg.NewRandomised()
	sampled, err := vecpedersencom.SampleCommitmentKey(curve, 3, prng)
	require.NoError(t, err)
	gs := sampled.Generators()

	_, err = vecpedersencom.NewCommitmentKeyUnchecked[*k256.Point, *k256.Scalar](nil, sampled.H())
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "empty generator vector")

	_, err = vecpedersencom.NewCommitmentKeyUnchecked(gs, nil)
	require.ErrorIs(t, err, vecpedersencom.ErrIsNil, "nil blinding generator")

	_, err = vecpedersencom.NewCommitmentKeyUnchecked(gs, curve.OpIdentity())
	require.ErrorIs(t, err, vecpedersencom.ErrIsIdentity, "identity blinding generator")

	withIdentity := sampled.Generators()
	withIdentity[1] = curve.OpIdentity()
	_, err = vecpedersencom.NewCommitmentKeyUnchecked(withIdentity, sampled.H())
	require.ErrorIs(t, err, vecpedersencom.ErrIsIdentity, "identity message generator")

	withNil := sampled.Generators()
	withNil[2] = nil
	_, err = vecpedersencom.NewCommitmentKeyUnchecked(withNil, sampled.H())
	require.ErrorIs(t, err, vecpedersencom.ErrIsNil, "nil message generator")

	repeated := sampled.Generators()
	repeated[2] = repeated[0]
	_, err = vecpedersencom.NewCommitmentKeyUnchecked(repeated, sampled.H())
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "repeated message generator")

	_, err = vecpedersencom.NewCommitmentKeyUnchecked(gs, gs[1])
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "blinding generator repeats a message generator")

	key, err := vecpedersencom.NewCommitmentKeyUnchecked(gs, sampled.H())
	require.NoError(t, err)
	require.True(t, key.Equal(sampled))
	require.Equal(t, 3, key.Length())
}

func TestSampleAndExtractCommitmentKey(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()

	_, err := vecpedersencom.SampleCommitmentKey(curve, 0, pcg.NewRandomised())
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument)
	_, err = vecpedersencom.SampleCommitmentKey(curve, 2, nil)
	require.ErrorIs(t, err, vecpedersencom.ErrIsNil)

	sampled, err := vecpedersencom.SampleCommitmentKey(curve, 3, pcg.NewRandomised())
	require.NoError(t, err)
	require.True(t, sampled.Generators()[0].Equal(curve.Generator()), "g_1 must be the canonical generator")

	first, err := vecpedersencom.ExtractCommitmentKey(hagrid.NewTranscript("test"), "label", curve, 5)
	require.NoError(t, err)
	second, err := vecpedersencom.ExtractCommitmentKey(hagrid.NewTranscript("test"), "label", curve, 5)
	require.NoError(t, err)
	require.True(t, first.Equal(second), "extraction must be deterministic")
	require.Equal(t, 5, first.Length())
	require.True(t, first.Generators()[0].Equal(curve.Generator()), "g_1 must be the canonical generator")

	other, err := vecpedersencom.ExtractCommitmentKey(hagrid.NewTranscript("test"), "other", curve, 5)
	require.NoError(t, err)
	require.False(t, first.Equal(other), "label must domain-separate extraction")

	_, err = vecpedersencom.ExtractCommitmentKey(hagrid.NewTranscript("test"), "", curve, 5)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument)
	_, err = vecpedersencom.ExtractCommitmentKey(hagrid.NewTranscript("test"), "label", curve, 0)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument)
}

func TestCommitOpenAndLengthChecks(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	prng := pcg.NewRandomised()
	key, err := vecpedersencom.SampleCommitmentKey(curve, 4, prng)
	require.NoError(t, err)

	message, err := vecpedersencom.NewMessage(randomScalars(t, 4))
	require.NoError(t, err)
	commitment, witness, err := commitments.Commit(key, message, prng)
	require.NoError(t, err)
	require.NoError(t, key.Open(commitment, message, witness))

	short, err := vecpedersencom.NewMessage(randomScalars(t, 3))
	require.NoError(t, err)
	_, err = key.CommitWithWitness(short, witness)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "message length must match key length")
	_, err = key.Shift(commitment, short)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument)
	_, err = key.MessageOp(message, short)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument)

	_, err = vecpedersencom.NewMessage[*k256.Scalar](nil)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument)
	_, err = vecpedersencom.NewMessage([]*k256.Scalar{nil})
	require.ErrorIs(t, err, vecpedersencom.ErrIsNil)

	// The commitment to a single coordinate coincides with pedersencom.
	single, err := vecpedersencom.NewCommitmentKeyUnchecked(key.Generators()[:1], key.H())
	require.NoError(t, err)
	scalar, err := pedersencom.NewCommitmentKeyUnchecked(key.Generators()[0], key.H())
	require.NoError(t, err)
	value := randomScalars(t, 1)[0]
	vectorMessage, err := vecpedersencom.NewMessage([]*k256.Scalar{value})
	require.NoError(t, err)
	scalarMessage, err := pedersencom.NewMessage(value)
	require.NoError(t, err)
	scalarWitness, err := pedersencom.NewWitness(witness.Value())
	require.NoError(t, err)
	fromVector, err := single.CommitWithWitness(vectorMessage, witness)
	require.NoError(t, err)
	fromScalar, err := scalar.CommitWithWitness(scalarMessage, scalarWitness)
	require.NoError(t, err)
	require.True(t, fromVector.Value().Equal(fromScalar.Value()))
}

func TestFold(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	prng := pcg.NewRandomised()
	key, err := vecpedersencom.SampleCommitmentKey(curve, 9, prng)
	require.NoError(t, err)
	scalars := randomScalars(t, 4)
	v := [2]*k256.Scalar{scalars[0], scalars[1]}
	w := [2]*k256.Scalar{scalars[2], scalars[3]}

	folded, err := key.Fold(v, w)
	require.NoError(t, err)
	require.Equal(t, 5, folded.Length())
	gs := key.Generators()
	fs := folded.Generators()
	require.True(t, fs[0].Equal(gs[0]), "first generator is kept")
	require.True(t, folded.H().Equal(key.H()), "blinding generator is kept")
	for i := range 2 {
		require.True(t, fs[1+i].Equal(gs[1+i].ScalarOp(v[0]).Op(gs[3+i].ScalarOp(v[1]))), "V'_%d", i)
		require.True(t, fs[3+i].Equal(gs[5+i].ScalarOp(w[0]).Op(gs[7+i].ScalarOp(w[1]))), "W'_%d", i)
	}

	// A commitment under the folded key equals the commitment under the
	// original key to the expanded message.
	m := randomScalars(t, 5)
	witness, err := vecpedersencom.NewWitness(randomScalars(t, 1)[0])
	require.NoError(t, err)
	foldedMessage, err := vecpedersencom.NewMessage(m)
	require.NoError(t, err)
	expanded, err := vecpedersencom.NewMessage([]*k256.Scalar{
		m[0],
		m[1].Mul(v[0]), m[2].Mul(v[0]), m[1].Mul(v[1]), m[2].Mul(v[1]),
		m[3].Mul(w[0]), m[4].Mul(w[0]), m[3].Mul(w[1]), m[4].Mul(w[1]),
	})
	require.NoError(t, err)
	underFolded, err := folded.CommitWithWitness(foldedMessage, witness)
	require.NoError(t, err)
	underOriginal, err := key.CommitWithWitness(expanded, witness)
	require.NoError(t, err)
	require.True(t, underFolded.Equal(underOriginal))

	_, err = folded.Fold(v, w)
	require.NoError(t, err, "a length-five key folds to length three")
	short, err := vecpedersencom.SampleCommitmentKey(curve, 3, prng)
	require.NoError(t, err)
	_, err = short.Fold(v, w)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "length three cannot fold")
	odd, err := vecpedersencom.SampleCommitmentKey(curve, 7, prng)
	require.NoError(t, err)
	_, err = odd.Fold(v, w)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "m = 3 is odd")
	_, err = key.Fold([2]*k256.Scalar{v[0], curve.ScalarField().Zero()}, w)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "zero fold scalar")
	_, err = key.Fold(v, [2]*k256.Scalar{nil, w[1]})
	require.ErrorIs(t, err, vecpedersencom.ErrIsNil, "nil fold scalar")
}

func TestTrapdoorKey(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	prng := pcg.NewRandomised()

	trapdoorKey, err := vecpedersencom.SampleTrapdoorKey(curve, 3, prng)
	require.NoError(t, err)
	exported := trapdoorKey.Export()
	require.Equal(t, 3, exported.Length())
	require.True(t, exported.Generators()[0].Equal(curve.Generator()), "g_1 must be the canonical generator")
	require.Len(t, trapdoorKey.Lambdas(), 2)

	message, err := vecpedersencom.NewMessage(randomScalars(t, 3))
	require.NoError(t, err)
	witness, err := trapdoorKey.SampleWitness(prng)
	require.NoError(t, err)
	viaTrapdoor, err := trapdoorKey.CommitWithWitness(message, witness)
	require.NoError(t, err)
	viaPublic, err := exported.CommitWithWitness(message, witness)
	require.NoError(t, err)
	require.True(t, viaTrapdoor.Equal(viaPublic))

	other, err := vecpedersencom.NewMessage(randomScalars(t, 3))
	require.NoError(t, err)
	equivocated, err := trapdoorKey.Equivocate(message, witness, other, prng)
	require.NoError(t, err)
	require.NoError(t, exported.Open(viaPublic, other, equivocated))
	require.ErrorIs(t, exported.Open(viaPublic, other, witness), commitments.ErrVerificationFailed)

	lambdas := trapdoorKey.Lambdas()
	mu := trapdoorKey.Mu()
	_, err = vecpedersencom.NewTrapdoorKey(curve.Generator(), []*k256.Scalar{lambdas[0], field.Zero()}, mu)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "zero trapdoor value")
	_, err = vecpedersencom.NewTrapdoorKey(curve.Generator(), []*k256.Scalar{lambdas[0], field.One()}, mu)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "unit trapdoor value")
	_, err = vecpedersencom.NewTrapdoorKey(curve.Generator(), []*k256.Scalar{lambdas[0], lambdas[0]}, mu)
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "repeated trapdoor value")
	_, err = vecpedersencom.NewTrapdoorKey(curve.Generator(), lambdas, lambdas[1])
	require.ErrorIs(t, err, vecpedersencom.ErrInvalidArgument, "mu repeats a lambda")
	_, err = vecpedersencom.NewTrapdoorKey(curve.Generator(), lambdas, nil)
	require.ErrorIs(t, err, vecpedersencom.ErrIsNil, "nil mu")
	_, err = vecpedersencom.NewTrapdoorKey(curve.OpIdentity(), lambdas, mu)
	require.ErrorIs(t, err, vecpedersencom.ErrIsIdentity)

	// A length-one trapdoor key has no lambdas and coincides with pedersencom.
	single, err := vecpedersencom.NewTrapdoorKey(curve.Generator(), nil, mu)
	require.NoError(t, err)
	require.Equal(t, 1, single.Length())
	require.True(t, single.H().Equal(curve.Generator().ScalarOp(mu)))

	data, err := serde.MarshalCBOR(trapdoorKey)
	require.NoError(t, err)
	decoded, err := serde.UnmarshalCBOR[*vecpedersencom.TrapdoorKey[*k256.Point, *k256.Scalar]](data)
	require.NoError(t, err)
	require.True(t, decoded.Equal(trapdoorKey))
	require.True(t, decoded.Export().Equal(exported))
}
