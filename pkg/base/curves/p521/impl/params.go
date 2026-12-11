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

// Curve parameters of secp521r1 (SEC 2 v2, Section 2.6.1; FIPS 186-4, Section D.1.2.5).
var (
	curveA               Fp
	curveB               Fp
	curveB3              Fp
	curveGx              Fp
	curveGy              Fp
	curveMessageExpander = h2c.NewXMDMessageExpander(sha512.New)

	// sqrtRatioC2 = sqrt(-Z) = sqrt(4) = 2 (RFC 9380, Appendix F.2.1.2).
	sqrtRatioC2 Fp

	// sswuZ = -4 (RFC 9380, Section 8.3).
	sswuZ Fp
)

type curveParams struct{}

// CurveHasherParams defines hash-to-curve parameters.
type CurveHasherParams struct{}
type curveMapperParams struct{}
type curveMapper = sswu.NonZeroPointMapper[*Fp, curveMapperParams, Fp]

//nolint:gochecknoinits // curve params initialization
func init() {
	curveA.MustSetHex("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc")
	curveB.MustSetHex("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00")
	curveB3.Add(&curveB, &curveB)
	curveB3.Add(&curveB3, &curveB)
	curveGx.MustSetHex("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66")
	curveGy.MustSetHex("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650")

	sqrtRatioC2.MustSetHex("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002")

	sswuZ.MustSetHex("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb")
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

// MulByA multiples provided element by -3 (p521 a=-3).
func (curveParams) MulByA(out *Fp, in *Fp) {
	mulByMinus3(out, in)
}

// MulBy3B multiples provided element by 3*b.
func (curveParams) MulBy3B(out *Fp, in *Fp) {
	out.Mul(in, &curveB3)
}

// L returns the hash-to-field length in bytes (RFC 9380, Section 8.3: L = 98).
func (CurveHasherParams) L() uint64 {
	return 98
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
