package impl

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

func benchElements(b *testing.B, n int) []Element {
	b.Helper()
	prng := pcg.NewRandomised()
	out := make([]Element, n)
	for i := range out {
		require.Equal(b, ct.True, out[i].SetRandom(prng))
	}
	return out
}

func BenchmarkMulGeneric(b *testing.B) {
	e := benchElements(b, 2)
	b.ResetTimer()
	for range b.N {
		mulGeneric(&e[0], &e[0], &e[1])
	}
}

func BenchmarkMulCLMUL(b *testing.B) {
	if !hasCLMUL {
		b.Skip("no carry-less multiply instructions on this CPU or build")
	}
	e := benchElements(b, 2)
	b.ResetTimer()
	for range b.N {
		mul(&e[0], &e[0], &e[1])
	}
}

// BenchmarkDot measures the dot product per term against a loop of reduced
// multiplications, for the 256-term columns of a 32768-OT extension.
func BenchmarkDot(b *testing.B) {
	const n = 256
	a := benchElements(b, n)
	c := benchElements(b, n)
	var out Element
	b.Run("MulAddLoop", func(b *testing.B) {
		for range b.N {
			var acc, p Element
			for i := range a {
				mul(&p, &a[i], &c[i])
				acc.Add(&acc, &p)
			}
			out = acc
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/n, "ns/term")
	})
	b.Run("DotProduct", func(b *testing.B) {
		for range b.N {
			dot(&out, a, c)
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/n, "ns/term")
	})
	_ = out
}
