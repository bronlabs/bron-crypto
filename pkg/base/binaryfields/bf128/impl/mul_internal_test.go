package impl

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

var edgeElements = []Element{
	{0, 0}, {1, 0}, {0, 1}, {1 << 63, 0}, {0, 1 << 63},
	{^uint64(0), 0}, {0, ^uint64(0)}, {^uint64(0), ^uint64(0)},
	{0x87, 0}, {0, 0x87 << 56},
}

func randomElement(t *testing.T, prng io.Reader) Element {
	t.Helper()
	var e Element
	require.Equal(t, ct.True, e.SetRandom(prng))
	return e
}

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

	check := func(x, y *Element) {
		var want, got Element
		mulGeneric(&want, x, y)
		mul(&got, x, y)
		require.Equal(t, want, got, "x=%v y=%v", x, y)
	}
	for i := range edgeElements {
		for j := range edgeElements {
			check(&edgeElements[i], &edgeElements[j])
		}
	}
	for range 4096 {
		x, y := randomElement(t, prng), randomElement(t, prng)
		check(&x, &y)
		check(&x, &x)

		var want Element
		mulGeneric(&want, &x, &y)
		aliased := x
		mul(&aliased, &aliased, &y)
		require.Equal(t, want, aliased)
	}
}

// TestSqrNGenericMatchesMul checks the bit-spreading squaring against the
// portable multiplication, for one squaring and for repeated squarings.
func TestSqrNGenericMatchesMul(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	for range 1024 {
		x := randomElement(t, prng)
		var want, got Element
		mulGeneric(&want, &x, &x)
		sqrNGeneric(&got, &x, 1)
		require.Equal(t, want, got, "x=%v", x)

		want = x
		for range 5 {
			mulGeneric(&want, &want, &want)
		}
		sqrNGeneric(&got, &x, 5)
		require.Equal(t, want, got, "x=%v", x)
	}
	var zero, got Element
	sqrNGeneric(&got, &Element{1, 0}, 0)
	require.Equal(t, Element{1, 0}, got)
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
	counts := []int{0, 1, 2, 3, 7, 14, 28, 63, 64, 127, 128}
	check := func(x *Element, n int) {
		var want, got Element
		sqrNGeneric(&want, x, n)
		sqrN(&got, x, n)
		require.Equal(t, want, got, "x=%v n=%d", x, n)
		aliased := *x
		sqrN(&aliased, &aliased, n)
		require.Equal(t, want, aliased, "x=%v n=%d aliased", x, n)
	}
	for i := range edgeElements {
		for _, n := range counts {
			check(&edgeElements[i], n)
		}
	}
	for range 512 {
		x := randomElement(t, prng)
		for _, n := range counts {
			check(&x, n)
		}
	}
}

// TestInvAgainstPortableMul checks that inv produces an inverse under the
// portable multiplication, so the hardware chain is validated against code
// that does not share its instructions, and that inv(0) = 0 and inv(1) = 1.
func TestInvAgainstPortableMul(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	one := Element{1, 0}
	for range 512 {
		x := randomElement(t, prng)
		for x.IsZero() == ct.True {
			x = randomElement(t, prng)
		}
		var xInv, product Element
		inv(&xInv, &x)
		mulGeneric(&product, &x, &xInv)
		require.Equal(t, one, product, "x=%v", x)
	}
	var got Element
	inv(&got, &one)
	require.Equal(t, one, got)
	inv(&got, &Element{})
	require.Equal(t, Element{}, got)
}

// TestDotMatchesReducedSum checks the dot product, on both paths, against
// the sum of individually reduced portable products, for every length the
// extensions use and a few odd ones, on edge and random inputs, with the
// output aliasing an operand, and on the empty sum.
func TestDotMatchesReducedSum(t *testing.T) {
	t.Parallel()
	t.Logf("carry-less multiply instructions in use: %v", hasCLMUL)
	prng := pcg.NewRandomised()
	reference := func(a, b []Element) Element {
		var acc Element
		for i := range a {
			var p Element
			mulGeneric(&p, &a[i], &b[i])
			acc.Add(&acc, &p)
		}
		return acc
	}
	for _, n := range []int{0, 1, 2, 3, 4, 7, 8, 9, 16, 31, 64, 257, 512} {
		a := make([]Element, n)
		b := make([]Element, n)
		for i := range a {
			if i < len(edgeElements) {
				a[i] = edgeElements[i]
				b[i] = edgeElements[len(edgeElements)-1-i]
			} else {
				a[i] = randomElement(t, prng)
				b[i] = randomElement(t, prng)
			}
		}
		want := reference(a, b)
		var got Element
		dotGeneric(&got, a, b)
		require.Equal(t, want, got, "portable, n=%d", n)
		dot(&got, a, b)
		require.Equal(t, want, got, "dispatched, n=%d", n)
		if n > 0 {
			aliasedA := append([]Element(nil), a...)
			dot(&aliasedA[0], aliasedA, b)
			require.Equal(t, want, aliasedA[0], "aliased, n=%d", n)
		}
	}
}
