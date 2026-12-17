package paillierecdsa_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

// benchmarkKeyLen is the production Paillier modulus length; the ring-Pedersen
// key is the shared 1024-bit test key, whose cost scales the same way.
const benchmarkKeyLen = 2048

func BenchmarkProve_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(b, curve, curve.ScalarField(), benchmarkKeyLen, prng)

	b.ResetTimer()
	for range b.N {
		commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
		require.NoError(b, err)
		_, err = inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, randomChallenge(b, prng))
		require.NoError(b, err)
	}
}

func BenchmarkVerify_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(b, curve, curve.ScalarField(), benchmarkKeyLen, prng)
	commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
	require.NoError(b, err)
	challenge := randomChallenge(b, prng)
	response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
	require.NoError(b, err)

	b.ResetTimer()
	for range b.N {
		require.NoError(b, inst.protocol.Verify(inst.statement, commitment, challenge, response))
	}
}
