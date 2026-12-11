package aggrange_test

import (
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/aggrange"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

// instance bundles everything an honest prover and verifier need for one run.
type instance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *aggrange.Parameters[E, S]
	statement *aggrange.Statement[E, S]
	witness   *aggrange.Witness[S]
	field     algebra.PrimeField[S]
}

func newInstance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], field algebra.PrimeField[S], digitBits, count int, prng io.Reader) *instance[E, S] {
	tb.Helper()
	params, err := aggrange.ExtractParameters(hagrid.NewTranscript("aggrange-params"), "test", group, digitBits, count)
	require.NoError(tb, err)
	values := make([]S, count)
	blindings := make([]S, count)
	for j := range count {
		values[j] = randomValue(tb, field, digitBits, prng)
		blindings[j], err = field.Random(prng)
		require.NoError(tb, err)
	}
	witness, err := aggrange.NewWitness(values, blindings)
	require.NoError(tb, err)
	statement, err := aggrange.Commit(params, witness)
	require.NoError(tb, err)
	return &instance[E, S]{
		params:    params,
		statement: statement,
		witness:   witness,
		field:     field,
	}
}

// randomValue samples a uniformly random value in [0, 2^digitBits).
func randomValue[S algebra.PrimeFieldElement[S]](tb testing.TB, field algebra.PrimeField[S], digitBits int, prng io.Reader) S {
	tb.Helper()
	buf := make([]byte, (digitBits+7)/8)
	_, err := io.ReadFull(prng, buf)
	require.NoError(tb, err)
	if excess := len(buf)*8 - digitBits; excess > 0 {
		buf[0] &= byte(0xff) >> excess
	}
	out, err := field.FromBytesBEReduce(buf)
	require.NoError(tb, err)
	return out
}

func sessionTape() transcripts.Transcript {
	tape := hagrid.NewTranscript("aggrange-session")
	tape.AppendBytes("context", []byte("outer protocol context"))
	return tape
}

// runInteractive drives the prover and verifier through every round and
// returns the verifier's final verdict.
func runInteractive[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](t *testing.T, inst *instance[E, S], prng io.Reader) error {
	t.Helper()
	prover, err := aggrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	verifier, err := aggrange.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)

	bitCommitment, err := prover.Round1()
	require.NoError(t, err)
	challenge, err := verifier.Round1(bitCommitment)
	require.NoError(t, err)
	message, err := prover.Round2(challenge)
	require.NoError(t, err)
	for range inst.params.WIP().Depth() {
		require.NotNil(t, message.Reduction())
		e, err := verifier.RoundN(message)
		require.NoError(t, err)
		message, err = prover.RoundN(e)
		require.NoError(t, err)
	}
	require.NotNil(t, message.Base())
	e, err := verifier.RoundN(message)
	require.NoError(t, err)
	response, err := prover.RoundFinal(e)
	require.NoError(t, err)
	return verifier.Verify(response)
}

func TestInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, shape := range [][2]int{{1, 1}, {4, 2}, {8, 4}, {1, 8}, {128, 2}} {
		t.Run(fmt.Sprintf("tau=%d,m=%d", shape[0], shape[1]), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			curve := k256.NewCurve()
			inst := newInstance(t, curve, curve.ScalarField(), shape[0], shape[1], prng)
			require.NoError(t, runInteractive(t, inst, prng))
		})
	}
}

func TestNonInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, shape := range [][2]int{{4, 2}, {128, 2}} {
		t.Run(fmt.Sprintf("tau=%d,m=%d", shape[0], shape[1]), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			curve := k256.NewCurve()
			inst := newInstance(t, curve, curve.ScalarField(), shape[0], shape[1], prng)

			prover, err := aggrange.NewProver(inst.params, inst.statement, inst.witness, prng)
			require.NoError(t, err)
			proof, err := prover.ProveNonInteractively(sessionTape())
			require.NoError(t, err)

			verifier, err := aggrange.NewVerifier(inst.params, inst.statement, nil)
			require.NoError(t, err)
			require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), proof))
		})
	}
}

func TestNonInteractiveHappyPath_P256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := p256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), 16, 4, prng)

	prover, err := aggrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verifier, err := aggrange.NewVerifier(inst.params, inst.statement, nil)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), proof))
}
