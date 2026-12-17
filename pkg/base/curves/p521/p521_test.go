package p521_test

import (
	"encoding/hex"
	"math/big"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/p521"
	p521Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/p521/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

const (
	// SEC 2 v2, Section 2.6.1: generator of secp521r1 (NIST P-521); y is even.
	generatorCompressedHex   = "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
	generatorUncompressedHex = "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66" +
		"011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"
	curveOrderHex = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
	baseFieldHex  = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

	// RFC 6979, Appendix A.2.7: private key x and public key U = xG on P-521,
	// left-padded to 66 bytes.
	rfc6979PrivateKeyHex = "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538"
	rfc6979PublicKeyHex  = "0401894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a4" +
		"00493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f746a28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa2bfdfcf5"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func Test_CurveParameters(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	require.Equal(t, "P521", curve.Name())
	require.Equal(t, 67, curve.ElementSize())
	require.Equal(t, 1, int(curve.Cofactor().Uint64()))
	require.Equal(t, mustHex(t, curveOrderHex), curve.Order().BytesBE())
	require.Equal(t, mustHex(t, curveOrderHex), p521.NewScalarField().Characteristic().BytesBE())
	require.Equal(t, mustHex(t, baseFieldHex), p521.NewBaseField().Order().BytesBE())
	require.Equal(t, 521, p521.NewBaseField().BitLen())
	require.Equal(t, 521, p521.NewScalarField().BitLen())
	require.Equal(t, 66, p521.NewBaseField().ElementSize())
	require.Equal(t, 66, p521.NewScalarField().ElementSize())
}

func Test_GeneratorEncoding(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	g := curve.Generator()
	require.Equal(t, mustHex(t, generatorCompressedHex), g.ToCompressed())
	require.Equal(t, mustHex(t, generatorUncompressedHex), g.ToUncompressed())

	fromCompressed, err := curve.FromCompressed(mustHex(t, generatorCompressedHex))
	require.NoError(t, err)
	require.True(t, fromCompressed.IsDesignatedGenerator())

	fromUncompressed, err := curve.FromUncompressed(mustHex(t, generatorUncompressedHex))
	require.NoError(t, err)
	require.True(t, fromUncompressed.IsDesignatedGenerator())

	x, err := g.AffineX()
	require.NoError(t, err)
	y, err := g.AffineY()
	require.NoError(t, err)
	fromAffine, err := curve.FromAffine(x, y)
	require.NoError(t, err)
	require.True(t, fromAffine.IsDesignatedGenerator())

	fromAffineX, err := curve.FromAffineX(x, y.IsOdd())
	require.NoError(t, err)
	require.True(t, fromAffineX.IsDesignatedGenerator())
	fromAffineXNeg, err := curve.FromAffineX(x, !y.IsOdd())
	require.NoError(t, err)
	require.True(t, fromAffineXNeg.Equal(g.Neg()))
}

func Test_ScalarBaseMulKnownAnswer(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	sk, err := curve.ScalarField().FromBytes(mustHex(t, rfc6979PrivateKeyHex))
	require.NoError(t, err)
	pk := curve.ScalarBaseMul(sk)
	require.Equal(t, mustHex(t, rfc6979PublicKeyHex), pk.ToUncompressed())

	msm, err := curve.MultiScalarMul([]*p521.Scalar{sk}, []*p521.Point{curve.Generator()})
	require.NoError(t, err)
	require.True(t, msm.Equal(pk))

	order, err := curve.ScalarField().FromWideBytes(mustHex(t, curveOrderHex))
	require.NoError(t, err)
	require.True(t, order.IsZero(), "curve order must reduce to zero in the scalar field")
}

func Test_IdentityEncoding(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	identity := curve.OpIdentity()

	// SEC 1, Section 2.3.3 tag 0x00 for the point at infinity, padded to the element size.
	compressed := identity.ToCompressed()
	require.Equal(t, make([]byte, 67), compressed)
	decoded, err := curve.FromCompressed(compressed)
	require.NoError(t, err)
	require.True(t, decoded.IsOpIdentity())

	uncompressed := identity.ToUncompressed()
	require.Equal(t, make([]byte, 133), uncompressed)
	decoded, err = curve.FromUncompressed(uncompressed)
	require.NoError(t, err)
	require.True(t, decoded.IsOpIdentity())

	// The identity has exactly one encoding per form: a 0x00 tag with a non-zero
	// payload, or a finite-point tag with a zero x-coordinate, must not decode to it.
	for _, tag := range []byte{0x02, 0x03} {
		zeroX := make([]byte, 67)
		zeroX[0] = tag
		p, err := curve.FromCompressed(zeroX)
		require.NoError(t, err)
		require.False(t, p.IsOpIdentity())
	}
	nonCanonical := make([]byte, 67)
	nonCanonical[66] = 1
	_, err = curve.FromCompressed(nonCanonical)
	require.Error(t, err)

	zeroXY := make([]byte, 133)
	zeroXY[0] = 0x04
	_, err = curve.FromUncompressed(zeroXY)
	require.Error(t, err, "(0, 0) is not on the curve")
	nonCanonical = make([]byte, 133)
	nonCanonical[132] = 1
	_, err = curve.FromUncompressed(nonCanonical)
	require.Error(t, err)
}

func Test_ZeroXPointsRoundTrip(t *testing.T) {
	t.Parallel()

	// b is a quadratic residue mod p, so (0, +-sqrt(b)) are valid points. Their
	// encodings must not collide with the identity.
	curve := p521.NewCurve()
	identity := curve.OpIdentity()
	zero := p521.NewBaseField().Zero()
	for _, odd := range []bool{false, true} {
		p, err := curve.FromAffineX(zero, odd)
		require.NoError(t, err)
		require.False(t, p.IsOpIdentity())
		y, err := p.AffineY()
		require.NoError(t, err)
		require.Equal(t, odd, y.IsOdd())
		require.False(t, y.IsZero())

		compressed := p.ToCompressed()
		require.NotEqual(t, identity.ToCompressed(), compressed)
		fromCompressed, err := curve.FromCompressed(compressed)
		require.NoError(t, err)
		require.True(t, fromCompressed.Equal(p))

		fromUncompressed, err := curve.FromUncompressed(p.ToUncompressed())
		require.NoError(t, err)
		require.True(t, fromUncompressed.Equal(p))

		serialised, err := cbor.Marshal(p)
		require.NoError(t, err)
		deserialized := new(p521.Point)
		require.NoError(t, cbor.Unmarshal(serialised, deserialized))
		require.True(t, deserialized.Equal(p))
		require.NotEqual(t, identity.HashCode(), p.HashCode())
	}
}

func Test_PointEncodingRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := p521.NewCurve()

	for range 16 {
		p, err := curve.Random(prng)
		require.NoError(t, err)

		fromCompressed, err := curve.FromCompressed(p.ToCompressed())
		require.NoError(t, err)
		require.True(t, fromCompressed.Equal(p))

		fromUncompressed, err := curve.FromUncompressed(p.ToUncompressed())
		require.NoError(t, err)
		require.True(t, fromUncompressed.Equal(p))

		negCompressed := p.Neg().ToCompressed()
		require.NotEqual(t, p.ToCompressed()[0], negCompressed[0])
		require.Equal(t, p.ToCompressed()[1:], negCompressed[1:])
	}
}

func Test_FromCompressedRejectsNonCanonicalX(t *testing.T) {
	t.Parallel()

	x := slices.Clone(p521Impl.FpModulus[:])
	slices.Reverse(x)
	for _, sign := range []byte{0x02, 0x03} {
		_, err := p521.NewCurve().FromCompressed(append([]byte{sign}, x...))
		require.Error(t, err)
	}
}

func Test_FromBytesRejectsMalformedInput(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	g := curve.Generator()

	_, err := curve.FromCompressed(g.ToCompressed()[:66])
	require.Error(t, err)
	_, err = curve.FromCompressed(append([]byte{0x04}, g.ToCompressed()[1:]...))
	require.Error(t, err)

	_, err = curve.FromUncompressed(g.ToUncompressed()[:132])
	require.Error(t, err)
	_, err = curve.FromUncompressed(append([]byte{0x02}, g.ToUncompressed()[1:]...))
	require.Error(t, err)

	offCurve := g.ToUncompressed()
	offCurve[132] ^= 1
	_, err = curve.FromUncompressed(offCurve)
	require.Error(t, err)

	// SEC 1, Section 2.3.4: coordinates must be in [0, p-1].
	yModulus := slices.Clone(p521Impl.FpModulus[:])
	slices.Reverse(yModulus)
	nonCanonicalY := slices.Concat(g.ToUncompressed()[:67], yModulus)
	_, err = curve.FromUncompressed(nonCanonicalY)
	require.Error(t, err)

	// The optional SEC 1 hybrid form (0x06 / 0x07) is not accepted, so each
	// point has exactly one uncompressed encoding.
	for _, tag := range []byte{0x06, 0x07} {
		hybrid := g.ToUncompressed()
		hybrid[0] = tag
		_, err = curve.FromUncompressed(hybrid)
		require.Error(t, err)

		compressedWithHybridTag := g.ToCompressed()
		compressedWithHybridTag[0] = tag
		_, err = curve.FromCompressed(compressedWithHybridTag)
		require.Error(t, err)
	}
}

func Test_EllipticInterop(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	curve := p521.NewCurve()
	ellipticCurve := curve.ToElliptic()
	require.Equal(t, "P-521", ellipticCurve.Params().Name)

	p, err := curve.Random(prng)
	require.NoError(t, err)
	x, err := p.AffineX()
	require.NoError(t, err)
	y, err := p.AffineY()
	require.NoError(t, err)
	xInt := new(big.Int).SetBytes(x.BytesBE())
	yInt := new(big.Int).SetBytes(y.BytesBE())
	require.True(t, ellipticCurve.IsOnCurve(xInt, yInt))

	sc, err := curve.ScalarField().Random(prng)
	require.NoError(t, err)
	expectedX, expectedY := ellipticCurve.ScalarBaseMult(sc.BytesBE())
	actual := curve.ScalarBaseMul(sc)
	actualX, err := actual.AffineX()
	require.NoError(t, err)
	actualY, err := actual.AffineY()
	require.NoError(t, err)
	require.Equal(t, expectedX.Bytes(), actualX.Cardinal().Big().Bytes())
	require.Equal(t, expectedY.Bytes(), actualY.Cardinal().Big().Bytes())
}

func Test_HashToCurveIsDeterministicAndOnCurve(t *testing.T) {
	t.Parallel()

	curve := p521.NewCurve()
	p1, err := curve.Hash([]byte("p521"))
	require.NoError(t, err)
	p2, err := curve.Hash([]byte("p521"))
	require.NoError(t, err)
	require.True(t, p1.Equal(p2))
	require.False(t, p1.IsOpIdentity())

	decoded, err := curve.FromUncompressed(p1.ToUncompressed())
	require.NoError(t, err)
	require.True(t, decoded.Equal(p1))
}

func Test_BaseFieldElementCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := p521.NewBaseField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(p521.BaseFieldElement)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_ScalarCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := p521.NewScalarField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(p521.Scalar)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_PointCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := p521.NewCurve().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(p521.Point)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}
