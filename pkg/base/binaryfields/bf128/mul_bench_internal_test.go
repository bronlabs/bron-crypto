package bf128

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

func BenchmarkMulGeneric(b *testing.B) {
	prng := pcg.NewRandomised()
	z, err := NewField().Random(prng)
	require.NoError(b, err)
	x, err := NewField().Random(prng)
	require.NoError(b, err)
	b.ResetTimer()
	for range b.N {
		mulGeneric(z, z, x)
	}
}

func BenchmarkMulCLMUL(b *testing.B) {
	if !hasCLMUL {
		b.Skip("no carry-less multiply instructions on this CPU or build")
	}
	prng := pcg.NewRandomised()
	z, err := NewField().Random(prng)
	require.NoError(b, err)
	x, err := NewField().Random(prng)
	require.NoError(b, err)
	b.ResetTimer()
	for range b.N {
		mul(z, z, x)
	}
}
