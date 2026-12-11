package impl_test

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	p384Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/p384/impl"

	_ "embed"
)

type rfc9380TestVectors struct {
	Suite   string              `json:"suite"`
	Dst     string              `json:"dst"`
	Vectors []rfc9360TestVector `json:"vectors"`
}

type rfc9360TestVector struct {
	Msg string             `json:"msg"`
	P   rfc9380TestPoint   `json:"p"`
	U   []string           `json:"u"`
	Q   []rfc9380TestPoint `json:"q"`
}

type rfc9380TestPoint struct {
	X string `json:"x"`
	Y string `json:"y"`
}

//go:embed testvectors/p384_xmd_sha384_sswu_ro.json
var roTestVectorsJson string

//go:embed testvectors/p384_xmd_sha384_sswu_nu.json
var nuTestVectorsJson string

func Test_HashToCurve(t *testing.T) {
	t.Parallel()

	var testVectors rfc9380TestVectors
	err := json.Unmarshal([]byte(roTestVectorsJson), &testVectors)
	require.NoError(t, err)
	require.Equal(t, "P384_XMD:SHA-384_SSWU_RO_", testVectors.Suite)

	for _, testVector := range testVectors.Vectors {
		t.Run(testVector.Msg, func(t *testing.T) {
			t.Parallel()

			var p p384Impl.Point
			p.Hash(testVectors.Dst, []byte(testVector.Msg))
			requirePointEquals(t, testVector.P, &p)
		})
	}
}

func Test_EncodeToCurve(t *testing.T) {
	t.Parallel()

	var testVectors rfc9380TestVectors
	err := json.Unmarshal([]byte(nuTestVectorsJson), &testVectors)
	require.NoError(t, err)
	require.Equal(t, "P384_XMD:SHA-384_SSWU_NU_", testVectors.Suite)

	for _, testVector := range testVectors.Vectors {
		t.Run(testVector.Msg, func(t *testing.T) {
			t.Parallel()

			var p p384Impl.Point
			p.Encode(testVectors.Dst, []byte(testVector.Msg))
			requirePointEquals(t, testVector.P, &p)
		})
	}
}

func requirePointEquals(t *testing.T, expected rfc9380TestPoint, p *p384Impl.Point) {
	t.Helper()

	var px, py p384Impl.Fp
	p.ToAffine(&px, &py)

	pxExpectedBytes, err := hex.DecodeString(expected.X)
	require.NoError(t, err)
	slices.Reverse(pxExpectedBytes)
	pyExpectedBytes, err := hex.DecodeString(expected.Y)
	require.NoError(t, err)
	slices.Reverse(pyExpectedBytes)

	require.Equal(t, pxExpectedBytes, px.Bytes())
	require.Equal(t, pyExpectedBytes, py.Bytes())
}
