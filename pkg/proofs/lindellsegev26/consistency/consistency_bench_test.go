package consistency_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

// The Lindell–Segev instantiation for 256-bit curves with a 2048-bit Paillier
// modulus: τ = 128, m = 2.
const (
	benchmarkDigitBits = 128
	benchmarkCount     = 2
	benchmarkKeyLen    = 2048
)

func BenchmarkProve_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	inst := newInstance(b, k256.NewCurve(), benchmarkDigitBits, benchmarkCount, benchmarkKeyLen, prng)
	challenge := randomChallenge(b, prng)

	b.ResetTimer()
	for range b.N {
		commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
		require.NoError(b, err)
		_, err = inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
		require.NoError(b, err)
	}
}

func BenchmarkVerify_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	inst := newInstance(b, k256.NewCurve(), benchmarkDigitBits, benchmarkCount, benchmarkKeyLen, prng)
	challenge := randomChallenge(b, prng)
	commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
	require.NoError(b, err)
	response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
	require.NoError(b, err)

	b.ResetTimer()
	for range b.N {
		require.NoError(b, inst.protocol.Verify(inst.statement, commitment, challenge, response))
	}
}

func BenchmarkValidatePublicKey_K256(b *testing.B) {
	prng := pcg.NewRandomised()
	inst := newInstance(b, k256.NewCurve(), benchmarkDigitBits, benchmarkCount, benchmarkKeyLen, prng)

	b.ResetTimer()
	for range b.N {
		require.NoError(b, inst.protocol.ValidatePublicKey(inst.publicKey))
	}
}
