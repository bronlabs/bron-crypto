package impl

import (
	pointsImpl "github.com/bronlabs/bron-crypto/pkg/base/curves/impl/points"
)

// Point represents a curve point in extended coordinates.
type Point = pointsImpl.TwistedEdwardsPointImpl[*Fp, curveParams, CurveHasherParams, curveMapper, Fp]
