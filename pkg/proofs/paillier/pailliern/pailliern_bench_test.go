package pailliern_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/proofs/paillier/pailliern"
)

const benchmarkKeyLen = 2048

func BenchmarkProveNonInteractively(b *testing.B) {
	prng := pcg.NewRandomised()
	secretKey := sampleKey(b, benchmarkKeyLen, prng)

	b.ResetTimer()
	for range b.N {
		prover, err := pailliern.NewProver(secretKey)
		require.NoError(b, err)
		_, err = prover.ProveNonInteractively(sessionTape())
		require.NoError(b, err)
	}
}

func BenchmarkVerifyNonInteractively(b *testing.B) {
	prng := pcg.NewRandomised()
	secretKey := sampleKey(b, benchmarkKeyLen, prng)
	prover, err := pailliern.NewProver(secretKey)
	require.NoError(b, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(b, err)

	b.ResetTimer()
	for range b.N {
		verifier, err := pailliern.NewVerifier(secretKey.Public(), prng)
		require.NoError(b, err)
		require.NoError(b, verifier.VerifyNonInteractively(sessionTape(), proof))
	}
}
