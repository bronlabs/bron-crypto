package paillierrange_test

import (
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

// testKeyLen is the Paillier modulus length of the tests. It exceeds the
// minimum modulus of every tested shape while keeping key generation fast.
const testKeyLen = 512

// instance bundles everything an honest prover and verifier need for one run.
type instance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *paillierrange.Parameters[E, S]
	publicKey *paillier.PublicKey
	statement *paillierrange.Statement
	witness   *paillierrange.Witness
}

func newInstance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], digitBits, count int, keyLen uint, prng io.Reader) *instance[E, S] {
	tb.Helper()
	params, err := paillierrange.ExtractParameters(hagrid.NewTranscript("paillierrange-params"), "test", group, digitBits, count)
	require.NoError(tb, err)
	secretKey, err := paillier.SampleSecretKey(keyLen, prng)
	require.NoError(tb, err)
	value, err := num.N().Random(num.N().Zero(), num.N().One().Lsh(uint(params.Length())), prng)
	require.NoError(tb, err)
	return newInstanceWithValue(tb, params, secretKey.Public(), value, prng)
}

// newInstanceWithValue encrypts value under publicKey and forms the
// statement and witness for it.
func newInstanceWithValue[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, params *paillierrange.Parameters[E, S], publicKey *paillier.PublicKey, value *num.Nat, prng io.Reader) *instance[E, S] {
	tb.Helper()
	nonce, err := publicKey.SampleNonce(prng)
	require.NoError(tb, err)
	plaintext, err := paillier.NewPlaintextFromNat(value, publicKey.PlaintextGroup().Modulus())
	require.NoError(tb, err)
	ciphertext, err := publicKey.EncryptWithNonce(plaintext, nonce)
	require.NoError(tb, err)
	statement, err := paillierrange.NewStatement(publicKey, ciphertext)
	require.NoError(tb, err)
	witness, err := paillierrange.NewWitness(value, nonce)
	require.NoError(tb, err)
	return &instance[E, S]{
		params:    params,
		publicKey: publicKey,
		statement: statement,
		witness:   witness,
	}
}

func sessionTape() transcripts.Transcript {
	tape := hagrid.NewTranscript("paillierrange-session")
	tape.AppendBytes("context", []byte("outer protocol context"))
	return tape
}

// runInteractive drives the prover and verifier through every round and
// returns the verifier's final verdict.
func runInteractive[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](t *testing.T, inst *instance[E, S], prng io.Reader) error {
	t.Helper()
	prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	verifier, err := paillierrange.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)

	round1, err := prover.Round1()
	require.NoError(t, err)
	challenge, err := verifier.Round1(round1)
	require.NoError(t, err)
	round2, err := prover.Round2(challenge)
	require.NoError(t, err)
	e, err := verifier.Round2(round2)
	require.NoError(t, err)
	depth := inst.params.Range().WIP().Depth()
	if depth > 0 {
		require.NotNil(t, round2.Inner().Reduction(), "the first inner message is a reduction")
	} else {
		require.NotNil(t, round2.Inner().Base(), "a length-one instance has no reduction")
	}
	for i := range depth {
		message, err := prover.RoundN(e)
		require.NoError(t, err)
		if i+1 < depth {
			require.NotNil(t, message.Reduction())
		} else {
			require.NotNil(t, message.Base(), "the last inner message is the base commitment")
		}
		e, err = verifier.RoundN(message)
		require.NoError(t, err)
	}
	response, err := prover.RoundFinal(e)
	require.NoError(t, err)
	return verifier.Verify(response)
}

// runNonInteractive produces and verifies a Fiat–Shamir proof.
func runNonInteractive[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](t *testing.T, inst *instance[E, S], prng io.Reader) error {
	t.Helper()
	prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)
	verifier, err := paillierrange.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	return verifier.VerifyNonInteractively(sessionTape(), proof)
}

func TestInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, shape := range [][2]int{{1, 1}, {4, 2}, {16, 4}, {128, 2}} {
		t.Run(fmt.Sprintf("tau=%d,m=%d", shape[0], shape[1]), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			inst := newInstance(t, k256.NewCurve(), shape[0], shape[1], testKeyLen, prng)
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
			inst := newInstance(t, k256.NewCurve(), shape[0], shape[1], testKeyLen, prng)
			require.NoError(t, runNonInteractive(t, inst, prng))
		})
	}
}

func TestNonInteractiveHappyPath_P256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	inst := newInstance(t, p256.NewCurve(), 16, 4, testKeyLen, prng)
	require.NoError(t, runNonInteractive(t, inst, prng))
}

func TestBoundaryValues(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	base := newInstance(t, curve, 4, 2, testKeyLen, prng)
	largest, err := num.N().One().Lsh(uint(base.params.Length())).Decrement()
	require.NoError(t, err)
	for name, value := range map[string]*num.Nat{"zero": num.N().Zero(), "largest": largest} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inst := newInstanceWithValue(t, base.params, base.publicKey, value, prng)
			require.NoError(t, runNonInteractive(t, inst, prng))
		})
	}
}
