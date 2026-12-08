package elligator2

import (
	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
)

// Edwards448PointMapper maps field elements to edwards448 using Elligator 2 on curve448
// followed by the 4-isogeny to edwards448 (RFC 9380, Section 6.8.2).
type Edwards448PointMapper[FP fieldsImpl.PrimeFieldElementPtr[FP, F], F any] struct{}

// Map maps u to a curve point represented by rational coordinates.
func (Edwards448PointMapper[FP, F]) Map(xn, xd, yn, yd, u FP) {
	mapToCurveElligator2Edwards448[FP](xn, xd, yn, yd, u)
}

// mapToCurveElligator2Edwards448 implements map_to_curve_elligator2_edwards448 (RFC 9380, Appendix G.2.4).
func mapToCurveElligator2Edwards448[FP fieldsImpl.PrimeFieldElementPtr[FP, F], F any](xnOut, xdOut, ynOut, ydOut, u *F) {
	var zero, one, xn, xd, yn, yd, xn2, xd2, xd4, yn2, yd2, xEn, xEd, yEn, yEd, tv1, tv2, tv3, tv4 F
	FP(&zero).SetZero()
	FP(&one).SetOne()

	//  1. (xn, xd, yn, yd) = map_to_curve_elligator2_curve448(u)
	mapToCurveElligator2Curve448[FP](&xn, &xd, &yn, &yd, u)
	//  2.  xn2 = xn^2
	FP(&xn2).Square(&xn)
	//  3.  xd2 = xd^2
	FP(&xd2).Square(&xd)
	//  4.  xd4 = xd2^2
	FP(&xd4).Square(&xd2)
	//  5.  yn2 = yn^2
	FP(&yn2).Square(&yn)
	//  6.  yd2 = yd^2
	FP(&yd2).Square(&yd)
	//  7.  xEn = xn2 - xd2
	FP(&xEn).Sub(&xn2, &xd2)
	//  8.  tv2 = xEn - xd2
	FP(&tv2).Sub(&xEn, &xd2)
	//  9.  xEn = xEn * xd2
	FP(&xEn).Mul(&xEn, &xd2)
	// 10.  xEn = xEn * yd
	FP(&xEn).Mul(&xEn, &yd)
	// 11.  xEn = xEn * yn
	FP(&xEn).Mul(&xEn, &yn)
	// 12.  xEn = xEn * 4
	FP(&xEn).Double(&xEn)
	FP(&xEn).Double(&xEn)
	// 13.  tv2 = tv2 * xn2
	FP(&tv2).Mul(&tv2, &xn2)
	// 14.  tv2 = tv2 * yd2
	FP(&tv2).Mul(&tv2, &yd2)
	// 15.  tv3 = 4 * yn2
	FP(&tv3).Double(&yn2)
	FP(&tv3).Double(&tv3)
	// 16.  tv1 = tv3 + yd2
	FP(&tv1).Add(&tv3, &yd2)
	// 17.  tv1 = tv1 * xd4
	FP(&tv1).Mul(&tv1, &xd4)
	// 18.  xEd = tv1 + tv2
	FP(&xEd).Add(&tv1, &tv2)
	// 19.  tv2 = tv2 * xn
	FP(&tv2).Mul(&tv2, &xn)
	// 20.  tv4 = xn * xd4
	FP(&tv4).Mul(&xn, &xd4)
	// 21.  yEn = tv3 - yd2
	FP(&yEn).Sub(&tv3, &yd2)
	// 22.  yEn = yEn * tv4
	FP(&yEn).Mul(&yEn, &tv4)
	// 23.  yEn = yEn - tv2
	FP(&yEn).Sub(&yEn, &tv2)
	// 24.  tv1 = xn2 + xd2
	FP(&tv1).Add(&xn2, &xd2)
	// 25.  tv1 = tv1 * xd2
	FP(&tv1).Mul(&tv1, &xd2)
	// 26.  tv1 = tv1 * xd
	FP(&tv1).Mul(&tv1, &xd)
	// 27.  tv1 = tv1 * yn2
	FP(&tv1).Mul(&tv1, &yn2)
	// 28.  tv1 = -2 * tv1
	FP(&tv1).Double(&tv1)
	FP(&tv1).Neg(&tv1)
	// 29.  yEd = tv2 + tv1
	FP(&yEd).Add(&tv2, &tv1)
	// 30.  tv4 = tv4 * yd2
	FP(&tv4).Mul(&tv4, &yd2)
	// 31.  yEd = yEd + tv4
	FP(&yEd).Add(&yEd, &tv4)
	// 32.  tv1 = xEd * yEd
	FP(&tv1).Mul(&xEd, &yEd)
	// 33.    e = tv1 == 0
	e := FP(&tv1).IsZero()
	// 34.  xEn = CMOV(xEn, 0, e)
	FP(&xEn).Select(e, &xEn, &zero)
	// 35.  xEd = CMOV(xEd, 1, e)
	FP(&xEd).Select(e, &xEd, &one)
	// 36.  yEn = CMOV(yEn, 1, e)
	FP(&yEn).Select(e, &yEn, &one)
	// 37.  yEd = CMOV(yEd, 1, e)
	FP(&yEd).Select(e, &yEd, &one)
	// 38. return (xEn, xEd, yEn, yEd)
	FP(xnOut).Set(&xEn)
	FP(xdOut).Set(&xEd)
	FP(ynOut).Set(&yEn)
	FP(ydOut).Set(&yEd)
}
