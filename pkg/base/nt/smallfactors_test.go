package nt_test

import (
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/nt"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

// naiveHasPrimeFactorBelow divides by every prime below bound one at a time.
func naiveHasPrimeFactorBelow(n *big.Int, bound uint32) bool {
	for p := uint32(2); p < bound; p++ {
		if !big.NewInt(int64(p)).ProbablyPrime(20) {
			continue
		}
		if new(big.Int).Mod(n, big.NewInt(int64(p))).Sign() == 0 {
			return true
		}
	}
	return false
}

func TestHasPrimeFactorBelow(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()

	t.Run("agrees with one-prime-at-a-time division", func(t *testing.T) {
		t.Parallel()
		for range 64 {
			raw := make([]byte, 32)
			_, err := io.ReadFull(prng, raw)
			require.NoError(t, err)
			raw[31] |= 1
			n, err := num.NPlus().FromBytesBE(raw)
			require.NoError(t, err)
			for _, bound := range []uint32{2, 3, 100, 1 << 12, 1 << 16} {
				require.Equal(t, naiveHasPrimeFactorBelow(new(big.Int).SetBytes(raw), bound), nt.HasPrimeFactorBelow(n, bound), "n=%x bound=%d", raw, bound)
			}
		}
	})
	t.Run("product of two large primes", func(t *testing.T) {
		t.Parallel()
		p, q, err := nt.GeneratePrimePair(num.NPlus(), 256, prng)
		require.NoError(t, err)
		require.False(t, nt.HasPrimeFactorBelow(p.Mul(q), 1<<16))
		// 65521 is the largest prime below 2^16.
		small, err := num.NPlus().FromBytesBE([]byte{0xff, 0xf1})
		require.NoError(t, err)
		require.True(t, nt.HasPrimeFactorBelow(small.Mul(p), 1<<16))
		require.False(t, nt.HasPrimeFactorBelow(small.Mul(p), 65521))
	})
}
