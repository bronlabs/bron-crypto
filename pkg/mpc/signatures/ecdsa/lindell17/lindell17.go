package lindell17

import (
	"encoding/binary"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
)

// Threshold is the number of shareholders in a Lindell17 signing quorum.
const Threshold = 2

// RangeDigitBits is τ, the digit width of the Paillier range argument inside
// the PDL proof of the DKG. Lindell and Segev use τ = 128 for 256-bit curves;
// it is kept for every curve and the digit count grows with the curve order.
const RangeDigitBits = 128

// RangeBits returns τ·m, the bit length of the range the DKG proves for every
// encrypted share component: the smallest power of two that is at least
// 2·RangeDigitBits and at least orderBits, the bit length of the curve order.
// A share component is below q < 2^(τ·m), and an accepted ciphertext is
// guaranteed to encrypt a value below 2^(τ·m). The range is a power of two
// because the Bulletproofs+ argument folds it, so a 384-bit order gives 512
// and a 521-bit order gives 1024 bits; the Paillier modulus bound of signing
// grows accordingly.
func RangeBits(orderBits int) int {
	bits := 2 * RangeDigitBits
	for bits < orderBits {
		bits *= 2
	}
	return bits
}

// RangeDigitCount returns m = RangeBits(orderBits) / RangeDigitBits.
func RangeDigitCount(orderBits int) int {
	return RangeBits(orderBits) / RangeDigitBits
}

// RangeBound returns 2^RangeBits(orderBits), the exclusive upper bound on the
// plaintext of every DKG-proven encrypted share component. Signing uses it to
// size the Paillier modulus against wrap-around.
func RangeBound(orderBits int) *num.Int {
	return num.N().One().Lsh(uint(RangeBits(orderBits))).Lift()
}

// KeyBound returns d·q·RangeBound for a share of d components over the
// scalar field of order q: the exclusive upper bound on the plaintext of the
// scaled key ciphertext that signing forms as ⊕_i (r·λ_i mod q) ⊙ c_i from
// the d component ciphertexts of the primary, each of which encrypts a value
// below RangeBound. It parameterises the partial-signature proof and the
// Paillier modulus bound. Both q and the bit length that sizes the range come
// from the field, the latter from its BitLen, which is also what the DKG uses
// to size the range it proves, so the two cannot drift apart.
func KeyBound[S algebra.PrimeFieldElement[S]](field algebra.PrimeField[S], componentCount int) (*num.Int, error) {
	if field == nil {
		return nil, ErrInvalidArgument.WithMessage("field must not be nil")
	}
	order, err := num.Z().FromCardinal(field.Order())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot read the field order")
	}
	return order.Mul(RangeBound(field.BitLen())).Mul(num.Z().FromUint64(uint64(componentCount))), nil
}

// QuorumBytes returns sorted quorum IDs in big-endian byte format.
func QuorumBytes(quorum ds.Set[sharing.ID]) [][]byte {
	if quorum == nil || quorum.Size() == 0 {
		return nil
	}
	bigS := make([][]byte, quorum.Size())
	for i, id := range slices.Sorted(quorum.Iter()) {
		bigS[i] = binary.BigEndian.AppendUint64(nil, uint64(id))
	}
	return bigS
}
