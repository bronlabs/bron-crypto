package wip_test

import (
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

// instance bundles everything an honest prover and verifier need for one run.
type instance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *wip.Parameters[E, S]
	statement *wip.Statement[E, S]
	witness   *wip.Witness[S]
	field     algebra.PrimeField[S]
}

func newInstance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], field algebra.PrimeField[S], n int, prng io.Reader) *instance[E, S] {
	tb.Helper()
	params, err := wip.ExtractParameters(hagrid.NewTranscript("wip-params"), "test", group, n)
	require.NoError(tb, err)
	a := randomVector(tb, field, n, prng)
	b := randomVector(tb, field, n, prng)
	alpha, err := field.Random(prng)
	require.NoError(tb, err)
	witness, err := wip.NewWitness(a, b, alpha)
	require.NoError(tb, err)
	y, err := algebrautils.Random(field, prng, func(e S) bool { return !e.IsZero() })
	require.NoError(tb, err)
	p, err := wip.Commit(params, witness, y)
	require.NoError(tb, err)
	statement, err := wip.NewStatement(p, y)
	require.NoError(tb, err)
	return &instance[E, S]{
		params:    params,
		statement: statement,
		witness:   witness,
		field:     field,
	}
}

func randomVector[S algebra.PrimeFieldElement[S]](tb testing.TB, field algebra.PrimeField[S], n int, prng io.Reader) []S {
	tb.Helper()
	out := make([]S, n)
	for i := range n {
		var err error
		out[i], err = field.Random(prng)
		require.NoError(tb, err)
	}
	return out
}

func sessionTape() transcripts.Transcript {
	tape := hagrid.NewTranscript("wip-session")
	tape.AppendBytes("context", []byte("outer protocol context"))
	return tape
}

// runInteractive drives the prover and verifier through every round and
// returns the verifier's final verdict.
func runInteractive[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](t *testing.T, inst *instance[E, S], prng io.Reader) error {
	t.Helper()
	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	verifier, err := wip.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)

	message, err := prover.Round1()
	require.NoError(t, err)
	for i := range inst.params.Depth() {
		require.NotNil(t, message.Reduction(), "message %d must be a reduction", i)
		require.Nil(t, message.Base())
		challenge, err := verifier.RoundN(message)
		require.NoError(t, err)
		message, err = prover.RoundN(challenge)
		require.NoError(t, err)
	}
	require.Nil(t, message.Reduction())
	require.NotNil(t, message.Base())
	challenge, err := verifier.RoundN(message)
	require.NoError(t, err)
	response, err := prover.RoundFinal(challenge)
	require.NoError(t, err)
	return verifier.Verify(response)
}

func TestInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2, 4, 8, 64, 256} {
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			curve := k256.NewCurve()
			inst := newInstance(t, curve, curve.ScalarField(), n, prng)
			require.NoError(t, runInteractive(t, inst, prng))
		})
	}
}

func TestNonInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2, 16, 256} {
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			curve := k256.NewCurve()
			inst := newInstance(t, curve, curve.ScalarField(), n, prng)

			prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
			require.NoError(t, err)
			proof, err := prover.ProveNonInteractively(sessionTape())
			require.NoError(t, err)
			require.Len(t, proof.Reductions(), inst.params.Depth())

			verifier, err := wip.NewVerifier(inst.params, inst.statement, nil)
			require.NoError(t, err)
			require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), proof))
		})
	}
}

func TestNonInteractiveHappyPath_P256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := p256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), 32, prng)

	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verifier, err := wip.NewVerifier(inst.params, inst.statement, nil)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), proof))
}
