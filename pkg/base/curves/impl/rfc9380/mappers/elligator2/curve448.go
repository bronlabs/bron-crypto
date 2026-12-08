package elligator2

import (
	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
)

// Constants of map_to_curve_elligator2_curve448 (RFC 9380, Appendix G.2.3):
// J = 156326 and c1 = (p - 3) / 4 as little-endian bytes.
const curve448Elligator2J = 156326

var curve448Elligator2C1 = [...]uint8{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbf,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
}

// mapToCurveElligator2Curve448 implements map_to_curve_elligator2_curve448 (RFC 9380, Appendix G.2.3)
// for the Montgomery curve448 (K = 1, Z = -1, q = 3 (mod 4)).
func mapToCurveElligator2Curve448[FP fieldsImpl.PrimeFieldElementPtr[FP, F], F any](xnOut, xdOut, ynOut, ydOut, u *F) {
	var zero, one, j, tv1, tv2, tv3, xd, x1n, x2n, gxd, gx1, y1, y2, xn, y, yNeg F
	FP(&zero).SetZero()
	FP(&one).SetOne()
	FP(&j).SetUint64(curve448Elligator2J)

	//  1.  tv1 = u^2
	FP(&tv1).Square(u)
	//  2.   e1 = tv1 == 1
	e1 := FP(&tv1).Equal(&one)
	//  3.  tv1 = CMOV(tv1, 0, e1)  # If Z * u^2 == -1, set tv1 = 0
	FP(&tv1).Select(e1, &tv1, &zero)
	//  4.   xd = 1 - tv1
	FP(&xd).Sub(&one, &tv1)
	//  5.  x1n = -J
	FP(&x1n).Neg(&j)
	//  6.  tv2 = xd^2
	FP(&tv2).Square(&xd)
	//  7.  gxd = tv2 * xd          # gxd = xd^3
	FP(&gxd).Mul(&tv2, &xd)
	//  8.  gx1 = -J * tv1          # x1n + J * xd
	FP(&gx1).Mul(&x1n, &tv1)
	//  9.  gx1 = gx1 * x1n         # x1n^2 + J * x1n * xd
	FP(&gx1).Mul(&gx1, &x1n)
	// 10.  gx1 = gx1 + tv2         # x1n^2 + J * x1n * xd + xd^2
	FP(&gx1).Add(&gx1, &tv2)
	// 11.  gx1 = gx1 * x1n         # x1n^3 + J * x1n^2 * xd + x1n * xd^2
	FP(&gx1).Mul(&gx1, &x1n)
	// 12.  tv3 = gxd^2
	FP(&tv3).Square(&gxd)
	// 13.  tv2 = gx1 * gxd         # gx1 * gxd
	FP(&tv2).Mul(&gx1, &gxd)
	// 14.  tv3 = tv3 * tv2         # gx1 * gxd^3
	FP(&tv3).Mul(&tv3, &tv2)
	// 15.   y1 = tv3^c1            # (gx1 * gxd^3)^((p - 3) / 4)
	fieldsImpl.Pow[FP](&y1, &tv3, curve448Elligator2C1[:])
	// 16.   y1 = y1 * tv2          # gx1 * gxd * (gx1 * gxd^3)^((p - 3) / 4)
	FP(&y1).Mul(&y1, &tv2)
	// 17.  x2n = -tv1 * x1n        # x2 = x2n / xd = -1 * u^2 * x1n / xd
	FP(&x2n).Mul(&tv1, &x1n)
	FP(&x2n).Neg(&x2n)
	// 18.   y2 = y1 * u
	FP(&y2).Mul(&y1, u)
	// 19.   y2 = CMOV(y2, 0, e1)
	FP(&y2).Select(e1, &y2, &zero)
	// 20.  tv2 = y1^2
	FP(&tv2).Square(&y1)
	// 21.  tv2 = tv2 * gxd
	FP(&tv2).Mul(&tv2, &gxd)
	// 22.   e2 = tv2 == gx1
	e2 := FP(&tv2).Equal(&gx1)
	// 23.   xn = CMOV(x2n, x1n, e2)  # If e2, x = x1, else x = x2
	FP(&xn).Select(e2, &x2n, &x1n)
	// 24.    y = CMOV(y2, y1, e2)    # If e2, y = y1, else y = y2
	FP(&y).Select(e2, &y2, &y1)
	// 25.   e3 = sgn0(y) == 1        # Fix sign of y
	e3 := sgn0(FP(&y))
	// 26.    y = CMOV(y, -y, e2 XOR e3)
	FP(&yNeg).Neg(&y)
	FP(&y).Select(e2^e3, &y, &yNeg)
	// 27. return (xn, xd, y, 1)
	FP(xnOut).Set(&xn)
	FP(xdOut).Set(&xd)
	FP(ynOut).Set(&y)
	FP(ydOut).SetOne()
}
