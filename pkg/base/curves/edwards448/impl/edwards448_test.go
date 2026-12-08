package impl_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	aimpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448/impl"
	h2c "github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380/mappers/elligator2"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"

	_ "embed"
)

type rfc9380TestVectors struct {
	Suite   string              `json:"suite"`
	Dst     string              `json:"dst"`
	Vectors []rfc9380TestVector `json:"vectors"`
}

type rfc9380TestVector struct {
	Msg string             `json:"msg"`
	P   rfc9380TestPoint   `json:"p"`
	U   []string           `json:"u"`
	Q   []rfc9380TestPoint `json:"q"`
}

type rfc9380TestPoint struct {
	X string `json:"x"`
	Y string `json:"y"`
}

//go:embed testvectors/edwards448_xof_shake256_ell2_ro.json
var roTestVectorsJson string

//go:embed testvectors/edwards448_xof_shake256_ell2_nu.json
var nuTestVectorsJson string

// RFC 7748, Section 4.2: order of the edwards448 base point.
const curveOrderHex = "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3"

func fpModulus() *big.Int {
	return new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 448), new(big.Int).Lsh(big.NewInt(1), 224)), big.NewInt(1))
}

func fpToBig(f *impl.Fp) *big.Int {
	return new(big.Int).SetBytes(sliceutils.Reversed(f.Bytes()))
}

func requireFpEqualsHexBE(t *testing.T, expectedHex string, f *impl.Fp) {
	t.Helper()
	expected, err := hex.DecodeString(expectedHex)
	require.NoError(t, err)
	slices.Reverse(expected)
	require.Equal(t, expected, f.Bytes())
}

func requirePointEquals(t *testing.T, expected rfc9380TestPoint, p *impl.Point) {
	t.Helper()

	var px, py impl.Fp
	require.Equal(t, ct.True, p.ToAffine(&px, &py))
	requireFpEqualsHexBE(t, expected.X, &px)
	requireFpEqualsHexBE(t, expected.Y, &py)
}

func Test_FpModulusConstants(t *testing.T) {
	t.Parallel()

	p := fpModulus()
	require.Equal(t, p.Bytes(), sliceutils.Reversed(impl.FpModulus[:]))
	require.Equal(t, 448, p.BitLen())
	require.Equal(t, int64(3), new(big.Int).Mod(p, big.NewInt(4)).Int64())

	// FpProgenitorExp = (p - 3) / 4.
	progenitorExp := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(3)), 2)
	require.Equal(t, progenitorExp.Bytes(), sliceutils.Reversed(impl.FpProgenitorExp[:]))

	// FpRootOfUnity = -1 = p - 1.
	require.Equal(t, new(big.Int).Sub(p, big.NewInt(1)), fpToBig(&impl.FpRootOfUnity))
}

func Test_FpInvSqrtAgainstBigInt(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	p := fpModulus()

	var zero impl.Fp
	require.Equal(t, ct.False, zero.Inv(&zero))

	for range 32 {
		var x impl.Fp
		require.Equal(t, ct.True, x.SetRandom(prng))
		xBig := fpToBig(&x)

		var inv impl.Fp
		require.Equal(t, ct.True, inv.Inv(&x))
		require.Equal(t, new(big.Int).ModInverse(xBig, p), fpToBig(&inv))

		var sq, root impl.Fp
		sq.Square(&x)
		require.Equal(t, ct.True, root.Sqrt(&sq))
		rootBig := fpToBig(&root)
		expected := new(big.Int).ModSqrt(fpToBig(&sq), p)
		if expected.Cmp(rootBig) != 0 {
			expected.Sub(p, expected)
		}
		require.Equal(t, expected, rootBig)

		// -x^2 is a non-residue since p = 3 (mod 4) and x != 0.
		var nonResidue impl.Fp
		nonResidue.Neg(&sq)
		require.Equal(t, ct.False, root.Sqrt(&nonResidue))
	}
}

func Test_FpSetBytesWideReducesModP(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	p := fpModulus()

	for _, size := range []int{1, 56, 84, 112} {
		wide := make([]byte, size)
		_, err := prng.Read(wide)
		require.NoError(t, err)

		var f impl.Fp
		require.Equal(t, ct.True, f.SetBytesWide(wide))
		expected := new(big.Int).Mod(new(big.Int).SetBytes(sliceutils.Reversed(wide)), p)
		require.Equal(t, expected, fpToBig(&f))
	}

	// Both halves equal to p must reduce to zero.
	wide := slices.Concat(impl.FpModulus[:], impl.FpModulus[:])
	var f impl.Fp
	require.Equal(t, ct.True, f.SetBytesWide(wide))
	require.Equal(t, ct.True, f.IsZero())
	require.Equal(t, ct.False, f.SetBytesWide(make([]byte, impl.FpWideBytes+1)))
}

func Test_FpLimbsRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	var x, y impl.Fp
	require.Equal(t, ct.True, x.SetRandom(prng))
	require.Equal(t, ct.True, y.SetLimbs(x.Limbs()))
	require.Equal(t, ct.True, x.Equal(&y))
	require.Equal(t, ct.False, y.SetLimbs(x.Limbs()[:6]))

	var u impl.Fp
	u.SetUint64(1<<56 + 5)
	require.Equal(t, big.NewInt(1<<56+5), fpToBig(&u))
}

func Test_GeneratorHasOrderL(t *testing.T) {
	t.Parallel()

	var g, e impl.Point
	g.SetGenerator()
	require.Equal(t, ct.False, g.IsZero())

	orderLE, err := hex.DecodeString(curveOrderHex)
	require.NoError(t, err)
	slices.Reverse(orderLE)
	aimpl.ScalarMulLowLevel(&e, &g, orderLE)
	require.Equal(t, ct.True, e.IsZero())

	// Round trip the generator through affine coordinates.
	var gx, gy impl.Fp
	require.Equal(t, ct.True, g.ToAffine(&gx, &gy))
	var fromAffine impl.Point
	require.Equal(t, ct.True, fromAffine.SetAffine(&gx, &gy))
	require.Equal(t, ct.True, fromAffine.Equal(&g))
	var fromY impl.Point
	require.Equal(t, ct.True, fromY.SetFromAffineY(&gy))
	var fromYNeg impl.Point
	fromYNeg.Neg(&fromY)
	require.Equal(t, ct.True, fromY.Equal(&g)|fromYNeg.Equal(&g))
}

func Test_SmallOrderPoints(t *testing.T) {
	t.Parallel()

	var zero, one, negOne impl.Fp
	zero.SetZero()
	one.SetOne()
	negOne.Neg(&one)

	// (0, -1) has order 2; it shares X = 0 with the identity (0, 1).
	var order2 impl.Point
	require.Equal(t, ct.True, order2.SetAffine(&zero, &negOne))
	require.Equal(t, ct.False, order2.IsZero())
	require.Equal(t, order2.IsZero(), order2.IsNonZero().Not())
	var doubled impl.Point
	doubled.Double(&order2)
	require.Equal(t, ct.True, doubled.IsZero())

	// (1, 0) has order 4, so clearing the cofactor maps it to the identity.
	var order4, cleared impl.Point
	require.Equal(t, ct.True, order4.SetAffine(&one, &zero))
	doubled.Double(&order4)
	require.Equal(t, ct.True, doubled.Equal(&order2))
	cleared.ClearCofactor(&order4)
	require.Equal(t, ct.True, cleared.IsZero())

	// (1, 1) is not on the curve.
	var offCurve impl.Point
	require.Equal(t, ct.False, offCurve.SetAffine(&one, &one))
}

func Test_HashToCurve(t *testing.T) {
	t.Parallel()

	var testVectors rfc9380TestVectors
	err := json.Unmarshal([]byte(roTestVectorsJson), &testVectors)
	require.NoError(t, err)
	require.Equal(t, "edwards448_XOF:SHAKE256_ELL2_RO_", testVectors.Suite)

	for _, testVector := range testVectors.Vectors {
		t.Run(testVector.Msg, func(t *testing.T) {
			t.Parallel()

			var u [2]impl.Fp
			h2c.HashToField(u[:], impl.CurveHasherParams{}, testVectors.Dst, []byte(testVector.Msg))
			requireFpEqualsHexBE(t, testVector.U[0], &u[0])
			requireFpEqualsHexBE(t, testVector.U[1], &u[1])

			for i := range 2 {
				requireMapEquals(t, testVector.Q[i], &u[i])
			}

			var p impl.Point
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
	require.Equal(t, "edwards448_XOF:SHAKE256_ELL2_NU_", testVectors.Suite)

	for _, testVector := range testVectors.Vectors {
		t.Run(testVector.Msg, func(t *testing.T) {
			t.Parallel()

			var u [1]impl.Fp
			h2c.HashToField(u[:], impl.CurveHasherParams{}, testVectors.Dst, []byte(testVector.Msg))
			requireFpEqualsHexBE(t, testVector.U[0], &u[0])
			requireMapEquals(t, testVector.Q[0], &u[0])

			var p impl.Point
			p.Encode(testVectors.Dst, []byte(testVector.Msg))
			requirePointEquals(t, testVector.P, &p)
		})
	}
}

// requireMapEquals checks map_to_curve_elligator2_edwards448(u) against the RFC 9380 Q value.
func requireMapEquals(t *testing.T, expected rfc9380TestPoint, u *impl.Fp) {
	t.Helper()

	var xn, xd, yn, yd, x, y impl.Fp
	elligator2.Edwards448PointMapper[*impl.Fp, impl.Fp]{}.Map(&xn, &xd, &yn, &yd, u)
	require.Equal(t, ct.True, x.Div(&xn, &xd))
	require.Equal(t, ct.True, y.Div(&yn, &yd))
	requireFpEqualsHexBE(t, expected.X, &x)
	requireFpEqualsHexBE(t, expected.Y, &y)

	// Q is on the curve but, in general, not in the prime-order subgroup.
	var q impl.Point
	require.Equal(t, ct.True, q.SetAffine(&x, &y))
	require.Equal(t, ct.True, q.Equal(&q))
}
