package wip_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
)

// benchmarkLength matches the τ·m = 256 instantiation of the Lindell–Segev
// Paillier range argument for 256-bit curves.
const benchmarkLength = 256

func BenchmarkProveNonInteractively_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(b, curve, curve.ScalarField(), benchmarkLength, prng)

	b.ResetTimer()
	for range b.N {
		prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
		require.NoError(b, err)
		_, err = prover.ProveNonInteractively(sessionTape())
		require.NoError(b, err)
	}
}

func BenchmarkVerifyNonInteractively_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(b, curve, curve.ScalarField(), benchmarkLength, prng)
	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(b, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(b, err)

	b.ResetTimer()
	for range b.N {
		verifier, err := wip.NewVerifier(inst.params, inst.statement, nil)
		require.NoError(b, err)
		require.NoError(b, verifier.VerifyNonInteractively(sessionTape(), proof))
	}
}
