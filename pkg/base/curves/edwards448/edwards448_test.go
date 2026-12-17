package edwards448_test

import (
	"encoding/hex"
	"math/big"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448"
	edwards448Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
)

const (
	// RFC 7748, Section 4.2: edwards448 parameters.
	baseFieldHex    = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	curveOrderHex   = "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3"
	generatorXDec   = "224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710"
	generatorYDec   = "298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660"
	pointBytes      = 57
	coordinateBytes = 56

	// RFC 9380, Appendix J.7.1: first edwards448_XOF:SHAKE256_ELL2_RO_ vector.
	rfc9380Dst    = "QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_"
	rfc9380EmptyX = "73036d4a88949c032f01507005c133884e2f0d81f9a950826245dda9e844fc78186c39daaa7147ead3e462cff60e9c6340b58134480b4d17"
	rfc9380EmptyY = "94c1d61b43728e5d784ef4fcb1f38e1075f3aef5e99866911de5a234f1aafdc26b554344742e6ba0420b71b298671bbeb2b7736618634610"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func mustDec(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	require.True(t, ok)
	return v
}

func Test_CurveParameters(t *testing.T) {
	t.Parallel()

	curve := edwards448.NewCurve()
	subgroup := edwards448.NewPrimeSubGroup()
	require.Equal(t, "edwards448", curve.Name())
	require.Equal(t, "edwards448(PrimeSubGroup)", subgroup.Name())
	require.Equal(t, pointBytes, curve.ElementSize())
	require.Equal(t, pointBytes, subgroup.ElementSize())
	require.Equal(t, uint64(4), curve.Cofactor().Uint64())
	require.Equal(t, uint64(4), subgroup.Cofactor().Uint64())
	require.Equal(t, mustHex(t, curveOrderHex), curve.Order().BytesBE())
	require.Equal(t, mustHex(t, curveOrderHex), subgroup.Order().BytesBE())
	require.Equal(t, mustHex(t, curveOrderHex), edwards448.NewScalarField().Characteristic().BytesBE())
	require.Equal(t, mustHex(t, baseFieldHex), edwards448.NewBaseField().Order().BytesBE())
	require.Equal(t, 448, edwards448.NewBaseField().BitLen())
	require.Equal(t, 446, edwards448.NewScalarField().BitLen())
	require.Equal(t, coordinateBytes, edwards448.NewBaseField().ElementSize())
	require.Equal(t, coordinateBytes, edwards448.NewScalarField().ElementSize())
	require.Equal(t, 2*coordinateBytes, edwards448.NewBaseField().WideElementSize())
	require.Equal(t, 2*coordinateBytes, edwards448.NewScalarField().WideElementSize())
}

func Test_GeneratorMatchesRFC7748(t *testing.T) {
	t.Parallel()

	subgroup := edwards448.NewPrimeSubGroup()
	g := subgroup.Generator()
	require.True(t, g.IsDesignatedGenerator())
	require.True(t, edwards448.NewCurve().PrimeSubGroupGenerator().IsPrimeSubGroupDesignatedGenerator())

	x, err := g.AffineX()
	require.NoError(t, err)
	y, err := g.AffineY()
	require.NoError(t, err)
	require.Equal(t, mustDec(t, generatorXDec), x.Cardinal().Big())
	require.Equal(t, mustDec(t, generatorYDec), y.Cardinal().Big())

	// RFC 8032, Section 5.2.2: y in little-endian plus the parity of x.
	expected := make([]byte, pointBytes)
	mustDec(t, generatorYDec).FillBytes(expected[:coordinateBytes])
	slices.Reverse(expected[:coordinateBytes])
	expected[pointBytes-1] = byte(mustDec(t, generatorXDec).Bit(0)) << 7
	require.Equal(t, expected, g.ToCompressed())
	require.Equal(t, slices.Concat(sliceutils.Reversed(y.Bytes()), sliceutils.Reversed(x.Bytes())), g.ToUncompressed())

	fromCompressed, err := subgroup.FromCompressed(g.ToCompressed())
	require.NoError(t, err)
	require.True(t, fromCompressed.IsDesignatedGenerator())
	fromUncompressed, err := subgroup.FromUncompressed(g.ToUncompressed())
	require.NoError(t, err)
	require.True(t, fromUncompressed.IsDesignatedGenerator())
	fromAffine, err := subgroup.FromAffine(x, y)
	require.NoError(t, err)
	require.True(t, fromAffine.IsDesignatedGenerator())

	// The generator has order L.
	order, err := edwards448.NewScalarField().FromWideBytes(mustHex(t, curveOrderHex))
	require.NoError(t, err)
	require.True(t, order.IsZero())
	_, err = edwards448.NewScalarField().FromBytes(mustHex(t, curveOrderHex))
	require.Error(t, err, "the order itself is not a canonical scalar")
	lMinusOne := edwards448.NewScalarField().One().Neg()
	require.True(t, subgroup.ScalarBaseMul(lMinusOne).Equal(g.Neg()))
	require.True(t, subgroup.ScalarBaseMul(lMinusOne).Add(g).IsOpIdentity())
}

func Test_FromClampedBytes(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	sf := edwards448.NewScalarField()

	_, err := sf.FromClampedBytes(make([]byte, coordinateBytes))
	require.Error(t, err)

	for range 8 {
		data := make([]byte, pointBytes)
		_, err := prng.Read(data)
		require.NoError(t, err)

		s, err := sf.FromClampedBytes(data)
		require.NoError(t, err)

		order := new(big.Int).SetBytes(mustHex(t, curveOrderHex))
		clamped := new(big.Int).SetBytes(sliceutils.Reversed(data))
		clamped.SetBit(clamped, 0, 0)
		clamped.SetBit(clamped, 1, 0)
		for bit := 448; bit < 456; bit++ {
			clamped.SetBit(clamped, bit, 0)
		}
		clamped.SetBit(clamped, 447, 1)
		require.Equal(t, clamped.Mod(clamped, order), s.Cardinal().Big())
	}
}

func Test_IdentityAndSmallOrderEncodings(t *testing.T) {
	t.Parallel()

	curve := edwards448.NewCurve()
	subgroup := edwards448.NewPrimeSubGroup()

	// (0, 1): the identity encodes as y = 1 with a clear sign bit.
	identity := make([]byte, pointBytes)
	identity[0] = 1
	require.Equal(t, identity, curve.OpIdentity().ToCompressed())
	decoded, err := curve.FromCompressed(identity)
	require.NoError(t, err)
	require.True(t, decoded.IsOpIdentity())
	decodedSubgroup, err := subgroup.FromCompressed(identity)
	require.NoError(t, err)
	require.True(t, decodedSubgroup.IsOpIdentity())

	// (0, -1) has order 2: it decodes on the full curve but not into the subgroup.
	order2 := make([]byte, pointBytes)
	copy(order2, edwards448Impl.FpModulus[:])
	order2[0]--
	decoded, err = curve.FromCompressed(order2)
	require.NoError(t, err)
	require.False(t, decoded.IsOpIdentity())
	require.True(t, decoded.Double().IsOpIdentity())
	require.False(t, decoded.IsTorsionFree())
	_, err = subgroup.FromCompressed(order2)
	require.Error(t, err)
	_, err = decoded.AsPrimeSubGroupPoint()
	require.Error(t, err)

	// RFC 8032, Section 5.2.3, step 4: x = 0 with the sign bit set is invalid.
	for _, encoded := range [][]byte{identity, order2} {
		nonCanonical := slices.Clone(encoded)
		nonCanonical[pointBytes-1] = 0x80
		_, err = curve.FromCompressed(nonCanonical)
		require.Error(t, err)
	}

	// (1, 0) has order 4: y = 0 and x odd.
	order4 := make([]byte, pointBytes)
	order4[pointBytes-1] = 0x80
	decoded, err = curve.FromCompressed(order4)
	require.NoError(t, err)
	one := edwards448.NewBaseField().One()
	x, err := decoded.AffineX()
	require.NoError(t, err)
	require.True(t, x.Equal(one))
	require.False(t, decoded.IsTorsionFree())
	require.False(t, decoded.Double().IsOpIdentity())
	require.True(t, decoded.Double().Double().IsOpIdentity())
	require.True(t, decoded.ClearCofactor().IsOpIdentity())
	_, err = subgroup.FromCompressed(order4)
	require.Error(t, err)

	// Cofactor-4 torsion added to a subgroup point is rejected by the subgroup decoder.
	mixed := subgroup.Generator().AsPoint().Add(decoded)
	require.False(t, mixed.IsTorsionFree())
	_, err = subgroup.FromCompressed(mixed.ToCompressed())
	require.Error(t, err)
	_, err = subgroup.FromUncompressed(mixed.ToUncompressed())
	require.Error(t, err)
}

func Test_FromCompressedRejectsNonCanonicalInput(t *testing.T) {
	t.Parallel()

	curve := edwards448.NewCurve()
	g := curve.PrimeSubGroupGenerator()

	// y >= p, with both signs.
	for _, sign := range []byte{0x00, 0x80} {
		encoded := make([]byte, pointBytes)
		copy(encoded, edwards448Impl.FpModulus[:])
		encoded[pointBytes-1] = sign
		_, err := curve.FromCompressed(encoded)
		require.Error(t, err)
	}

	// Bits other than the sign bit set in the last byte.
	for _, last := range []byte{0x01, 0x7f, 0x81, 0xff} {
		encoded := g.ToCompressed()
		encoded[pointBytes-1] = last
		_, err := curve.FromCompressed(encoded)
		require.Error(t, err)
	}

	// Wrong lengths.
	_, err := curve.FromCompressed(g.ToCompressed()[:coordinateBytes])
	require.Error(t, err)
	_, err = curve.FromCompressed(append(g.ToCompressed(), 0))
	require.Error(t, err)

	// A y-coordinate without a matching x: y = 2 gives x^2 = 3 / (4d - 1), a non-residue.
	two := make([]byte, pointBytes)
	two[0] = 2
	_, err = curve.FromCompressed(two)
	require.Error(t, err)

	// Uncompressed: wrong length, off curve, and non-canonical coordinates.
	_, err = curve.FromUncompressed(g.ToUncompressed()[:2*coordinateBytes-1])
	require.Error(t, err)
	offCurve := g.ToUncompressed()
	offCurve[0] ^= 1
	_, err = curve.FromUncompressed(offCurve)
	require.Error(t, err)
	nonCanonicalX := slices.Concat(g.ToUncompressed()[:coordinateBytes], edwards448Impl.FpModulus[:])
	_, err = curve.FromUncompressed(nonCanonicalX)
	require.Error(t, err)
}

func Test_PointEncodingRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := edwards448.NewCurve()
	subgroup := edwards448.NewPrimeSubGroup()

	for range 16 {
		p, err := curve.Random(prng)
		require.NoError(t, err)
		require.True(t, p.IsTorsionFree(), "random points are sampled in the prime subgroup")

		compressed := p.ToCompressed()
		require.Len(t, compressed, pointBytes)
		fromCompressed, err := curve.FromCompressed(compressed)
		require.NoError(t, err)
		require.True(t, fromCompressed.Equal(p))
		fromSubgroup, err := subgroup.FromCompressed(compressed)
		require.NoError(t, err)
		require.True(t, fromSubgroup.AsPoint().Equal(p))

		fromUncompressed, err := curve.FromUncompressed(p.ToUncompressed())
		require.NoError(t, err)
		require.True(t, fromUncompressed.Equal(p))

		// Negation only flips the sign byte.
		negCompressed := p.Neg().ToCompressed()
		require.Equal(t, compressed[:coordinateBytes], negCompressed[:coordinateBytes])
		require.Equal(t, byte(0x80), compressed[pointBytes-1]^negCompressed[pointBytes-1])

		var unmarshalled edwards448.Point
		require.NoError(t, unmarshalled.UnmarshalBinary(compressed))
		require.True(t, unmarshalled.Equal(p))
	}
}

func Test_ScalarMultiplicationConsistency(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	subgroup := edwards448.NewPrimeSubGroup()
	sf := edwards448.NewScalarField()

	a, err := sf.Random(prng)
	require.NoError(t, err)
	b, err := sf.Random(prng)
	require.NoError(t, err)
	p, err := subgroup.Random(prng)
	require.NoError(t, err)

	// (a + b) P = aP + bP and (ab) G = a(bG).
	require.True(t, p.ScalarMul(a.Add(b)).Equal(p.ScalarMul(a).Add(p.ScalarMul(b))))
	require.True(t, subgroup.ScalarBaseMul(a.Mul(b)).Equal(subgroup.ScalarBaseMul(b).ScalarMul(a)))

	msm, err := subgroup.MultiScalarMul([]*edwards448.Scalar{a, b}, []*edwards448.PrimeSubGroupPoint{subgroup.Generator(), p})
	require.NoError(t, err)
	require.True(t, msm.Equal(subgroup.ScalarBaseMul(a).Add(p.ScalarMul(b))))
	require.True(t, subgroup.ScalarBaseOp(sf.Zero()).IsOpIdentity())
}

func Test_HashToCurve(t *testing.T) {
	t.Parallel()

	curve := edwards448.NewCurve()
	subgroup := edwards448.NewPrimeSubGroup()

	p, err := curve.HashWithDst(rfc9380Dst, []byte(""))
	require.NoError(t, err)
	x, err := p.AffineX()
	require.NoError(t, err)
	y, err := p.AffineY()
	require.NoError(t, err)
	require.Equal(t, mustHex(t, rfc9380EmptyX), x.BytesBE())
	require.Equal(t, mustHex(t, rfc9380EmptyY), y.BytesBE())

	p1, err := subgroup.Hash([]byte("edwards448"))
	require.NoError(t, err)
	p2, err := curve.Hash([]byte("edwards448"))
	require.NoError(t, err)
	require.True(t, p1.AsPoint().Equal(p2))
	require.False(t, p1.IsOpIdentity())
	p3, err := curve.Hash([]byte("edwards448!"))
	require.NoError(t, err)
	require.False(t, p3.Equal(p2))

	fe, err := edwards448.NewBaseField().Hash([]byte("edwards448"))
	require.NoError(t, err)
	require.False(t, fe.IsZero())
	sc, err := edwards448.NewScalarField().Hash([]byte("edwards448"))
	require.NoError(t, err)
	require.False(t, sc.IsZero())
}

func Test_BaseFieldElementCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := edwards448.NewBaseField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(edwards448.BaseFieldElement)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_ScalarCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := edwards448.NewScalarField().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(edwards448.Scalar)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))
}

func Test_PointCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	e, err := edwards448.NewCurve().Random(prng)
	require.NoError(t, err)
	serialised, err := cbor.Marshal(e)
	require.NoError(t, err)
	deserialized := new(edwards448.Point)
	err = cbor.Unmarshal(serialised, &deserialized)
	require.NoError(t, err)
	require.True(t, deserialized.Equal(e))

	p, err := edwards448.NewPrimeSubGroup().Random(prng)
	require.NoError(t, err)
	serialised, err = cbor.Marshal(p)
	require.NoError(t, err)
	deserializedSubgroup := new(edwards448.PrimeSubGroupPoint)
	err = cbor.Unmarshal(serialised, &deserializedSubgroup)
	require.NoError(t, err)
	require.True(t, deserializedSubgroup.Equal(p))
}
