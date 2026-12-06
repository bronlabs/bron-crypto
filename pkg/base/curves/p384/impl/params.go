package impl

import (
	"crypto/sha512"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	pointsImpl "github.com/bronlabs/bron-crypto/pkg/base/curves/impl/points"
	h2c "github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380/mappers/sswu"
)

var (
	_ pointsImpl.ShortWeierstrassCurveParams[*Fp] = curveParams{}
	_ h2c.HasherParams                            = CurveHasherParams{}
	_ sswu.NonZeroPointMapperParams[*Fp]          = curveMapperParams{}
	_ h2c.PointMapper[*Fp]                        = curveMapper{}
)

var (
	curveA               Fp
	curveB               Fp
	curveB3              Fp
	curveGx              Fp
	curveGy              Fp
	curveMessageExpander = h2c.NewXMDMessageExpander(sha512.New384)

	// sqrtRatioC2 = sqrt(-Z) = sqrt(12) mod p (RFC 9380, Appendix F.2.1.2).
	sqrtRatioC2 Fp

	// sswuZ = -12 (RFC 9380, Section 8.3).
	sswuZ Fp
)

type curveParams struct{}

// CurveHasherParams defines hash-to-curve parameters.
type CurveHasherParams struct{}
type curveMapperParams struct{}
type curveMapper = sswu.NonZeroPointMapper[*Fp, curveMapperParams, Fp]

//nolint:gochecknoinits // curve params initialization
func init() {
	curveA.MustSetHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc")
	curveB.MustSetHex("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef")
	curveB3.Add(&curveB, &curveB)
	curveB3.Add(&curveB3, &curveB)
	curveGx.MustSetHex("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7")
	curveGy.MustSetHex("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")

	sqrtRatioC2.MustSetHex("2accb4a656b0249c71f0500e83da2fdd7f98e383d68b53871f872fcb9ccb80c53c0de1f8a80f7e1914e2ec69f5a626b3")

	sswuZ.MustSetHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffff3")
}

// ClearCofactor clears the cofactor of the input point.
func (curveParams) ClearCofactor(xOut, yOut, zOut, xIn, yIn, zIn *Fp) {
	xOut.Set(xIn)
	yOut.Set(yIn)
	zOut.Set(zIn)
}

// SetGenerator sets generator coordinates.
func (curveParams) SetGenerator(xOut, yOut, zOut *Fp) {
	xOut.Set(&curveGx)
	yOut.Set(&curveGy)
	zOut.SetOne()
}

// AddA adds the curve A parameter to in.
func (curveParams) AddA(out, in *Fp) {
	out.Add(in, &curveA)
}

// AddB adds the curve B parameter to in.
func (curveParams) AddB(out, in *Fp) {
	out.Add(in, &curveB)
}

// MulByA multiples provided element by -3 (p384 a=-3).
func (curveParams) MulByA(out *Fp, in *Fp) {
	mulByMinus3(out, in)
}

// MulBy3B multiples provided element by 3*b.
func (curveParams) MulBy3B(out *Fp, in *Fp) {
	out.Mul(in, &curveB3)
}

// L returns the hash-to-field length in bytes.
func (CurveHasherParams) L() uint64 {
	return 72
}

// MessageExpander returns the RFC 9380 message expander.
func (CurveHasherParams) MessageExpander() h2c.MessageExpander {
	return curveMessageExpander
}

// MulByA multiplies by the curve A parameter.
func (curveMapperParams) MulByA(out, in *Fp) {
	mulByMinus3(out, in)
}

// MulByB multiplies by the curve B parameter.
func (curveMapperParams) MulByB(out, in *Fp) {
	out.Mul(in, &curveB)
}

// SetZ sets the SSWU Z parameter.
func (curveMapperParams) SetZ(out *Fp) {
	out.Set(&sswuZ)
}

// SqrtRatio computes sqrt(u/v) with curve-specific parameters.
//
// Since p = 3 mod 4, the exponent c1 = (p - 3) / 4 of RFC 9380 Appendix F.2.1.2
// equals the Tonelli-Shanks progenitor exponent (p - 1) / 2^(e+1) with e = 1.
func (curveMapperParams) SqrtRatio(y, u, v *Fp) (ok ct.Bool) {
	return sswu.SqrtRatio3Mod4(y, FpProgenitorExp[:], &sqrtRatioC2, u, v)
}

// Sgn0 returns the sign bit per RFC 9380.
func (curveMapperParams) Sgn0(v *Fp) ct.Bool {
	return ct.Bool(uint64(v.Bytes()[0] & 0b1))
}

func mulByMinus3(out, in *Fp) {
	var n1, n2 Fp
	n1.Neg(in)        // -1
	n2.Add(&n1, &n1)  // -2
	out.Add(&n1, &n2) // -3
}
