package cggmp21_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p521"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/cggmp21"
)

func TestProtocolParameter(t *testing.T) {
	t.Parallel()

	paillierKeyLen := 2048
	k256Params, err := cggmp21.NewParameters(k256.NewCurve(), paillierKeyLen)
	require.NoError(t, err)
	require.Equal(t, 256, k256Params.Kappa())
	require.Equal(t, 256, k256Params.L())
	require.Equal(t, 512, k256Params.Epsilon())
	require.Equal(t, 1280, k256Params.LPrime())
	require.Equal(t, k256Params.LogN(), paillierKeyLen)
}

func TestProtocolParameterP521(t *testing.T) {
	t.Parallel()

	// kappa is the 521-bit order rounded up to a byte, so l' + epsilon = 3696
	// bits: a 4096-bit Paillier modulus is needed and 2048 bits are rejected.
	p521Params, err := cggmp21.NewParameters(p521.NewCurve(), 4096)
	require.NoError(t, err)
	require.Equal(t, 528, p521Params.Kappa())
	require.Equal(t, 528, p521Params.L())
	require.Equal(t, 1056, p521Params.Epsilon())
	require.Equal(t, 2640, p521Params.LPrime())
	require.Equal(t, 4096, p521Params.LogN())

	_, err = cggmp21.NewParameters(p521.NewCurve(), 2048)
	require.Error(t, err)
}

func TestPaillierKeyLength(t *testing.T) {
	t.Parallel()

	// 256-bit curves stay at the IFC length; P-521 needs 3696 bits, rounded up
	// to the next multiple of 256.
	k256KeyLen, err := cggmp21.PaillierKeyLength(k256.NewCurve())
	require.NoError(t, err)
	require.Equal(t, 3072, k256KeyLen)

	p521KeyLen, err := cggmp21.PaillierKeyLength(p521.NewCurve())
	require.NoError(t, err)
	require.Equal(t, 3840, p521KeyLen)
	_, err = cggmp21.NewParameters(p521.NewCurve(), p521KeyLen)
	require.NoError(t, err)
}
