package edwards25519_test

import (
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	edwards25519Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

func Test_FromCompressedRejectsNonCanonicalY(t *testing.T) {
	t.Parallel()

	y := edwards25519Impl.FpModulus
	for _, sign := range []byte{0x00, 0x80} {
		encoded := y
		encoded[edwards25519Impl.FpBytes-1] |= sign
		_, err := edwards25519.NewCurve().FromCompressed(encoded[:])
		require.Error(t, err)
	}
}

// RFC 8032, Section 5.1.3, step 4: x = 0 with the sign bit set is not a valid encoding.
func Test_FromCompressedRejectsSignBitWithZeroX(t *testing.T) {
	t.Parallel()

	curve := edwards25519.NewCurve()
	identity := make([]byte, edwards25519Impl.FpBytes)
	identity[0] = 1
	decoded, err := curve.FromCompressed(identity)
	require.NoError(t, err)
	require.True(t, decoded.IsOpIdentity())

	order2 := make([]byte, edwards25519Impl.FpBytes)
	copy(order2, edwards25519Impl.FpModulus[:])
	order2[0]--
	decoded, err = curve.FromCompressed(order2)
	require.NoError(t, err)
	require.True(t, decoded.Double().IsOpIdentity())

	for _, encoded := range [][]byte{identity, order2} {
		nonCanonical := slices.Clone(encoded)
		nonCanonical[edwards25519Impl.FpBytes-1] |= 0x80
		_, err := curve.FromCompressed(nonCanonical)
		require.Error(t, err)
	}
}

func Test_BaseFieldElementCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := edwards25519.NewBaseField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(edwards25519.BaseFieldElement)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_ScalarCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := edwards25519.NewScalarField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(edwards25519.Scalar)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_PointCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := edwards25519.NewCurve().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(edwards25519.Point)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}
