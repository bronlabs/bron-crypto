package impl

import (
	"crypto/sha3"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/points"
	h2c "github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/impl/rfc9380/mappers/elligator2"
)

// Hash-to-curve parameters of edwards448_XOF:SHAKE256_ELL2_RO_ (RFC 9380, Section 8.6).
const (
	// hashToFieldL is the number of uniform bytes per field element (L).
	hashToFieldL = 84
	// securityParameter is the target security level in bits (k).
	securityParameter = 224
)

var (
	_ points.TwistedEdwardsCurveParams[*Fp] = curveParams{}
	_ h2c.HasherParams                      = CurveHasherParams{}
	_ h2c.PointMapper[*Fp]                  = curveMapper{}

	curveD   Fp
	curveD2  Fp
	curveGx  Fp
	curveGy  Fp
	curveGxy Fp
)

// Curve constants of edwards448 (RFC 7748, Section 4.2): x^2 + y^2 = 1 + d x^2 y^2
// with d = -39081 and the base point (X(P), Y(P)).
//
//nolint:gochecknoinits // parameters initialization
func init() {
	curveD.MustSetHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6756")
	curveD2.Double(&curveD)
	curveGx.MustSetHex("4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e")
	curveGy.MustSetHex("693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14")
	curveGxy.Mul(&curveGx, &curveGy)
}

type curveParams struct{}

// CurveHasherParams defines hash-to-curve parameters.
type CurveHasherParams struct{}

type curveMapper = elligator2.Edwards448PointMapper[*Fp, Fp]

// SetGenerator sets generator coordinates.
func (curveParams) SetGenerator(xOut, yOut, tOut, zOut *Fp) {
	xOut.Set(&curveGx)
	yOut.Set(&curveGy)
	tOut.Set(&curveGxy)
	zOut.SetOne()
}

// ClearCofactor multiplies the input point by the cofactor 4 (h_eff of RFC 9380, Section 8.6).
func (curveParams) ClearCofactor(xOut, yOut, tOut, zOut, xIn, yIn, tIn, zIn *Fp) {
	var out Point
	out.X.Set(xIn)
	out.Y.Set(yIn)
	out.T.Set(tIn)
	out.Z.Set(zIn)
	out.Double(&out)
	out.Double(&out)

	xOut.Set(&out.X)
	yOut.Set(&out.Y)
	tOut.Set(&out.T)
	zOut.Set(&out.Z)
}

// SetA sets the curve A parameter, which is 1 for the untwisted edwards448.
func (curveParams) SetA(out *Fp) {
	out.SetOne()
}

// MulByA multiplies by the curve A parameter, which is 1.
func (curveParams) MulByA(out, in *Fp) {
	out.Set(in)
}

// MulByD multiplies by the curve D parameter.
func (curveParams) MulByD(out, in *Fp) {
	out.Mul(in, &curveD)
}

// MulBy2D multiplies by 2*D.
func (curveParams) MulBy2D(out, in *Fp) {
	out.Mul(in, &curveD2)
}

// L returns the hash-to-field length in bytes.
func (CurveHasherParams) L() uint64 {
	return hashToFieldL
}

// MessageExpander returns the RFC 9380 expand_message_xof instance for SHAKE256.
// A fresh XOF is created per call because the expander keeps the XOF state.
func (CurveHasherParams) MessageExpander() h2c.MessageExpander {
	return h2c.NewXOFMessageExpander(sha3.NewSHAKE256(), securityParameter)
}
