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

// TestSqrNGenericMatchesMul checks the bit-spreading squaring against the
// portable multiplication, for one squaring and for repeated squarings.
func TestSqrNGenericMatchesMul(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	for range 1024 {
		x, err := NewField().Random(prng)
		require.NoError(t, err)
		var want, got FieldElement
		mulGeneric(&want, x, x)
		sqrNGeneric(&got, x, 1)
		require.Equal(t, want, got, "x=%v", x)

		want = *x
		for range 5 {
			mulGeneric(&want, &want, &want)
		}
		sqrNGeneric(&got, x, 5)
		require.Equal(t, want, got, "x=%v", x)
	}
	var zero, got FieldElement
	sqrNGeneric(&got, &FieldElement{1, 0}, 0)
	require.Equal(t, FieldElement{1, 0}, got)
	sqrNGeneric(&got, &zero, 3)
	require.Equal(t, zero, got)
}

// TestSqrNMatchesGeneric checks the carry-less multiply instruction squaring
// against the portable one for the repetition counts the inversion chain
// uses and for aliased output.
func TestSqrNMatchesGeneric(t *testing.T) {
	t.Parallel()
	if !hasCLMUL {
		t.Skip("no carry-less multiply instructions on this CPU or build")
	}
	prng := pcg.NewRandomised()
	edge := []FieldElement{
		{0, 0}, {1, 0}, {0, 1}, {1 << 63, 0}, {0, 1 << 63},
		{^uint64(0), 0}, {0, ^uint64(0)}, {^uint64(0), ^uint64(0)},
		{0x87, 0}, {0, 0x87 << 56},
	}
	counts := []int{0, 1, 2, 3, 7, 14, 28, 63, 64, 127, 128}
	check := func(x *FieldElement, n int) {
		var want, got FieldElement
		sqrNGeneric(&want, x, n)
		sqrN(&got, x, n)
		require.Equal(t, want, got, "x=%v n=%d", x, n)
		aliased := x.Clone()
		sqrN(aliased, aliased, n)
		require.Equal(t, want, *aliased, "x=%v n=%d aliased", x, n)
	}
	for i := range edge {
		for _, n := range counts {
			check(&edge[i], n)
		}
	}
	for range 512 {
		x, err := NewField().Random(prng)
		require.NoError(t, err)
		for _, n := range counts {
			check(x, n)
		}
	}
}

// TestInvAgainstPortableMul checks that inv produces an inverse under the
// portable multiplication, so the hardware chain is validated against code
// that does not share its instructions, and that inv(0) = 0 and inv(1) = 1.
func TestInvAgainstPortableMul(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	one := FieldElement{1, 0}
	for range 512 {
		x, err := NewField().RandomNonZero(prng)
		require.NoError(t, err)
		var xInv, product FieldElement
		inv(&xInv, x)
		mulGeneric(&product, x, &xInv)
		require.Equal(t, one, product, "x=%v", x)
	}
	var got FieldElement
	inv(&got, &one)
	require.Equal(t, one, got)
	inv(&got, &FieldElement{})
	require.Equal(t, FieldElement{}, got)
}
