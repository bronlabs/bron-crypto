package vecpedersencom

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
)

// multiScalarOperator is implemented by groups with a native multi-scalar
// multiplication, such as the repository's elliptic curves.
type multiScalarOperator[E, S any] interface {
	MultiScalarOp(scalars []S, points []E) (E, error)
}

// multiScalarOp computes Π points[i]^{scalars[i]}, using the group's native
// multi-scalar multiplication when available and a generic Pippenger
// evaluation otherwise. The caller guarantees matching, non-empty inputs.
func multiScalarOp[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](group algebra.PrimeGroup[E, S], scalars []S, points []E) (E, error) {
	if native, ok := any(group).(multiScalarOperator[E, S]); ok {
		out, err := native.MultiScalarOp(scalars, points)
		if err != nil {
			return *new(E), errs.Wrap(err).WithMessage("native multi-scalar multiplication failed")
		}
		return out, nil
	}
	return algebrautils.MultiScalarMul(scalars, points), nil
}
