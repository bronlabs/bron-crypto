package paillierrange_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
)

// The Lindell–Segev instantiation for 256-bit curves with a 2048-bit Paillier
// modulus: τ = 128, m = 2.
const (
	benchmarkDigitBits = 128
	benchmarkCount     = 2
	benchmarkKeyLen    = 2048
)

func BenchmarkProveNonInteractively_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	inst := newInstance(b, k256.NewCurve(), benchmarkDigitBits, benchmarkCount, benchmarkKeyLen, prng)

	b.ResetTimer()
	for range b.N {
		prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
		require.NoError(b, err)
		_, err = prover.ProveNonInteractively(sessionTape())
		require.NoError(b, err)
	}
}

func BenchmarkVerifyNonInteractively_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	inst := newInstance(b, k256.NewCurve(), benchmarkDigitBits, benchmarkCount, benchmarkKeyLen, prng)
	prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(b, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(b, err)

	b.ResetTimer()
	for range b.N {
		verifier, err := paillierrange.NewVerifier(inst.params, inst.statement, prng)
		require.NoError(b, err)
		require.NoError(b, verifier.VerifyNonInteractively(sessionTape(), proof))
	}
}
