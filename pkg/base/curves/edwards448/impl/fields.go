//go:generate go run github.com/bronlabs/bron-crypto/tools/field-codegen --mode unsaturated-solinas --fiat-only --modulus "2^448 - 2^224 - 1" --type Fp
//go:generate go run github.com/bronlabs/bron-crypto/tools/field-codegen --mode word-by-word-montgomery --modulus "2^446 - 13818066809895115352007386748515426880336692474882178609894547503885" --type Fq --sqrt sqrt
package impl

import (
	fieldsImpl "github.com/bronlabs/bron-crypto/pkg/base/algebra/impl/fields"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
)

// sqrt is the square-root routine wired into the generated Fq. The group
// order is 3 mod 4, so Tonelli-Shanks degenerates to a single exponentiation.
func sqrt[FP fieldsImpl.FiniteFieldElementPtr[FP, F], F any](out, x, rootOfUnity *F, e uint64, progenitorExp []uint8) (ok ct.Bool) {
	return fieldsImpl.TonelliShanks[FP, F](out, x, rootOfUnity, e, progenitorExp)
}
