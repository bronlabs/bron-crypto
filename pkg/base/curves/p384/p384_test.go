package p384_test

import (
	"encoding/hex"
	"math/big"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/p384"
	p384Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/p384/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

const (
	// SEC 2 v2, Section 2.5.1: generator of secp384r1 (NIST P-384).
	generatorCompressedHex   = "03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
	generatorUncompressedHex = "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7" +
		"3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
	curveOrderHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
	baseFieldHex  = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"

	// RFC 6979, Appendix A.2.6: private key x and public key U = xG on P-384.
	rfc6979PrivateKeyHex = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5"
	rfc6979PublicKeyHex  = "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13" +
		"8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func Test_CurveParameters(t *testing.T) {
	t.Parallel()

	curve := p384.NewCurve()
	require.Equal(t, "P384", curve.Name())
	require.Equal(t, 49, curve.ElementSize())
	require.Equal(t, 1, int(curve.Cofactor().Uint64()))
	require.Equal(t, mustHex(t, curveOrderHex), curve.Order().BytesBE())
	require.Equal(t, mustHex(t, curveOrderHex), p384.NewScalarField().Characteristic().BytesBE())
	require.Equal(t, mustHex(t, baseFieldHex), p384.NewBaseField().Order().BytesBE())
	require.Equal(t, 384, p384.NewBaseField().BitLen())
	require.Equal(t, 384, p384.NewScalarField().BitLen())
	require.Equal(t, 48, p384.NewBaseField().ElementSize())
	require.Equal(t, 48, p384.NewScalarField().ElementSize())
}

func Test_GeneratorEncoding(t *testing.T) {
	t.Parallel()

	curve := p384.NewCurve()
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

	curve := p384.NewCurve()
	sk, err := curve.ScalarField().FromBytes(mustHex(t, rfc6979PrivateKeyHex))
	require.NoError(t, err)
	pk := curve.ScalarBaseMul(sk)
	require.Equal(t, mustHex(t, rfc6979PublicKeyHex), pk.ToUncompressed())

	msm, err := curve.MultiScalarMul([]*p384.Scalar{sk}, []*p384.Point{curve.Generator()})
	require.NoError(t, err)
	require.True(t, msm.Equal(pk))

	order, err := curve.ScalarField().FromWideBytes(mustHex(t, curveOrderHex))
	require.NoError(t, err)
	require.True(t, order.IsZero(), "curve order must reduce to zero in the scalar field")
}

func Test_IdentityEncoding(t *testing.T) {
	t.Parallel()

	curve := p384.NewCurve()
	identity := curve.OpIdentity()

	// SEC 1, Section 2.3.3 tag 0x00 for the point at infinity, padded to the element size.
	compressed := identity.ToCompressed()
	require.Equal(t, make([]byte, 49), compressed)
	decoded, err := curve.FromCompressed(compressed)
	require.NoError(t, err)
	require.True(t, decoded.IsOpIdentity())

	uncompressed := identity.ToUncompressed()
	require.Equal(t, make([]byte, 97), uncompressed)
	decoded, err = curve.FromUncompressed(uncompressed)
	require.NoError(t, err)
	require.True(t, decoded.IsOpIdentity())

	// The identity has exactly one encoding per form: a 0x00 tag with a non-zero
	// payload, or a finite-point tag with a zero x-coordinate, must not decode to it.
	for _, tag := range []byte{0x02, 0x03} {
		zeroX := make([]byte, 49)
		zeroX[0] = tag
		p, err := curve.FromCompressed(zeroX)
		require.NoError(t, err)
		require.False(t, p.IsOpIdentity())
	}
	nonCanonical := make([]byte, 49)
	nonCanonical[48] = 1
	_, err = curve.FromCompressed(nonCanonical)
	require.Error(t, err)

	zeroXY := make([]byte, 97)
	zeroXY[0] = 0x04
	_, err = curve.FromUncompressed(zeroXY)
	require.Error(t, err, "(0, 0) is not on the curve")
	nonCanonical = make([]byte, 97)
	nonCanonical[96] = 1
	_, err = curve.FromUncompressed(nonCanonical)
	require.Error(t, err)
}

func Test_ZeroXPointsRoundTrip(t *testing.T) {
	t.Parallel()

	// b is a quadratic residue mod p, so (0, +-sqrt(b)) are valid points. Their
	// encodings must not collide with the identity.
	curve := p384.NewCurve()
	identity := curve.OpIdentity()
	zero := p384.NewBaseField().Zero()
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
		deserialized := new(p384.Point)
		require.NoError(t, cbor.Unmarshal(serialised, deserialized))
		require.True(t, deserialized.Equal(p))
		require.NotEqual(t, identity.HashCode(), p.HashCode())
	}
}

func Test_PointEncodingRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := p384.NewCurve()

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

	x := slices.Clone(p384Impl.FpModulus[:])
	slices.Reverse(x)
	for _, sign := range []byte{0x02, 0x03} {
		_, err := p384.NewCurve().FromCompressed(append([]byte{sign}, x...))
		require.Error(t, err)
	}
}

func Test_FromBytesRejectsMalformedInput(t *testing.T) {
	t.Parallel()

	curve := p384.NewCurve()
	g := curve.Generator()

	_, err := curve.FromCompressed(g.ToCompressed()[:48])
	require.Error(t, err)
	_, err = curve.FromCompressed(append([]byte{0x04}, g.ToCompressed()[1:]...))
	require.Error(t, err)

	_, err = curve.FromUncompressed(g.ToUncompressed()[:96])
	require.Error(t, err)
	_, err = curve.FromUncompressed(append([]byte{0x02}, g.ToUncompressed()[1:]...))
	require.Error(t, err)

	offCurve := g.ToUncompressed()
	offCurve[96] ^= 1
	_, err = curve.FromUncompressed(offCurve)
	require.Error(t, err)

	// SEC 1, Section 2.3.4: coordinates must be in [0, p-1].
	yModulus := slices.Clone(p384Impl.FpModulus[:])
	slices.Reverse(yModulus)
	nonCanonicalY := slices.Concat(g.ToUncompressed()[:49], yModulus)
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

	curve := p384.NewCurve()
	ellipticCurve := curve.ToElliptic()
	require.Equal(t, "P-384", ellipticCurve.Params().Name)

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

	curve := p384.NewCurve()
	p1, err := curve.Hash([]byte("p384"))
	require.NoError(t, err)
	p2, err := curve.Hash([]byte("p384"))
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

	e, err := p384.NewBaseField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(p384.BaseFieldElement)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_ScalarCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := p384.NewScalarField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(p384.Scalar)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_PointCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := p384.NewCurve().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(p384.Point)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}
