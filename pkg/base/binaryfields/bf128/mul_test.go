package bf128

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

// TestMulMatchesGeneric checks the carry-less multiply instruction path
// against the portable implementation on inputs that stress the reduction
// (zero, one, lone top bits, all ones, the polynomial tail) and on random
// pairs, including squarings and aliased outputs.
func TestMulMatchesGeneric(t *testing.T) {
	t.Parallel()
	t.Logf("carry-less multiply instructions in use: %v", hasCLMUL)
	if !hasCLMUL {
		t.Skip("no carry-less multiply instructions on this CPU or build")
	}
	prng := pcg.NewRandomised()

	edge := []FieldElement{
		{0, 0}, {1, 0}, {0, 1}, {1 << 63, 0}, {0, 1 << 63},
		{^uint64(0), 0}, {0, ^uint64(0)}, {^uint64(0), ^uint64(0)},
		{0x87, 0}, {0, 0x87 << 56},
	}
	check := func(x, y *FieldElement) {
		var want, got FieldElement
		mulGeneric(&want, x, y)
		mul(&got, x, y)
		require.Equal(t, want, got, "x=%v y=%v", x, y)
	}
	for i := range edge {
		for j := range edge {
			check(&edge[i], &edge[j])
		}
	}
	for range 4096 {
		x, err := NewField().Random(prng)
		require.NoError(t, err)
		y, err := NewField().Random(prng)
		require.NoError(t, err)
		check(x, y)
		check(x, x)

		var want FieldElement
		mulGeneric(&want, x, y)
		aliased := x.Clone()
		mul(aliased, aliased, y)
		require.Equal(t, want, *aliased)
	}
}
