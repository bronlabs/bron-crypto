package pdl_test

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
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/pdl"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

// Paillier modulus lengths of the tests. The modulus must exceed
// q·2^(τ·m+κs+1), i.e. about 345 bits for τ·m = 8 and 594 bits for τ·m = 256
// on a 256-bit curve.
const (
	smallKeyLen = 512
	wideKeyLen  = 1024
)

// instance bundles everything an honest prover and verifier need for one run.
type instance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	params    *pdl.Parameters[E, S]
	publicKey *paillier.PublicKey
	statement *pdl.Statement[E, S]
	witness   *pdl.Witness
}

func newInstance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], digitBits, count int, keyLen uint, prng io.Reader) *instance[E, S] {
	tb.Helper()
	params, err := pdl.ExtractParameters(hagrid.NewTranscript("pdl-params"), "test", group, digitBits, count)
	require.NoError(tb, err)
	secretKey, err := paillier.SampleSecretKey(keyLen, prng)
	require.NoError(tb, err)
	value, err := num.N().Random(num.N().Zero(), num.N().One().Lsh(uint(params.Length())), prng)
	require.NoError(tb, err)
	return newInstanceWithValue(tb, params, secretKey.Public(), value, prng)
}

// newInstanceWithValue encrypts value under publicKey, computes Q1 = x1·G
// and forms the statement and witness.
func newInstanceWithValue[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, params *pdl.Parameters[E, S], publicKey *paillier.PublicKey, value *num.Nat, prng io.Reader) *instance[E, S] {
	tb.Helper()
	nonce, err := publicKey.SampleNonce(prng)
	require.NoError(tb, err)
	plaintext, err := paillier.NewPlaintextFromNat(value, publicKey.PlaintextGroup().Modulus())
	require.NoError(tb, err)
	ciphertext, err := publicKey.EncryptWithNonce(plaintext, nonce)
	require.NoError(tb, err)
	key := params.Range().DigitCommitmentKey()
	point := key.CommitmentGroup().Generator().ScalarOp(toScalar(tb, key.WitnessGroup(), value))
	statement, err := pdl.NewStatement(publicKey, ciphertext, point)
	require.NoError(tb, err)
	witness, err := pdl.NewWitness(value, nonce)
	require.NoError(tb, err)
	return &instance[E, S]{
		params:    params,
		publicKey: publicKey,
		statement: statement,
		witness:   witness,
	}
}

// toScalar reduces a non-negative integer into the scalar field.
func toScalar[S algebra.PrimeFieldElement[S]](tb testing.TB, field algebra.PrimeField[S], value *num.Nat) S {
	tb.Helper()
	if value.IsZero() {
		return field.Zero()
	}
	out, err := field.FromBytesBEReduce(value.BytesBE())
	require.NoError(tb, err)
	return out
}

func sessionTape() transcripts.Transcript {
	tape := hagrid.NewTranscript("pdl-session")
	tape.AppendBytes("context", []byte("outer protocol context"))
	return tape
}

// runInteractive drives the prover and verifier through every round and
// returns the verifier's final verdict.
func runInteractive[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](t *testing.T, inst *instance[E, S], prng io.Reader) error {
	t.Helper()
	prover, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	verifier, err := pdl.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)

	commitment, err := prover.Round1()
	require.NoError(t, err)
	challenge, err := verifier.Round1(commitment)
	require.NoError(t, err)
	round2, err := prover.Round2(challenge)
	require.NoError(t, err)
	rangeChallenge, err := verifier.Round2(round2)
	require.NoError(t, err)
	round3, err := prover.Round3(rangeChallenge)
	require.NoError(t, err)
	e, err := verifier.Round3(round3)
	require.NoError(t, err)
	for range inst.params.Range().Range().WIP().Depth() {
		message, err := prover.RoundN(e)
		require.NoError(t, err)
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
	prover, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)
	verifier, err := pdl.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	return verifier.VerifyNonInteractively(sessionTape(), proof)
}

type shape struct {
	digitBits, count int
	keyLen           uint
}

func (s shape) String() string {
	return fmt.Sprintf("tau=%d,m=%d,N=%d", s.digitBits, s.count, s.keyLen)
}

func TestInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, s := range []shape{{1, 1, smallKeyLen}, {4, 2, smallKeyLen}, {16, 4, smallKeyLen}, {128, 2, wideKeyLen}} {
		t.Run(s.String(), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			inst := newInstance(t, k256.NewCurve(), s.digitBits, s.count, s.keyLen, prng)
			require.NoError(t, runInteractive(t, inst, prng))
		})
	}
}

func TestNonInteractiveHappyPath_K256(t *testing.T) {
	t.Parallel()
	for _, s := range []shape{{4, 2, smallKeyLen}, {128, 2, wideKeyLen}} {
		t.Run(s.String(), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			inst := newInstance(t, k256.NewCurve(), s.digitBits, s.count, s.keyLen, prng)
			require.NoError(t, runNonInteractive(t, inst, prng))
		})
	}
}

func TestNonInteractiveHappyPath_P256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	inst := newInstance(t, p256.NewCurve(), 16, 4, smallKeyLen, prng)
	require.NoError(t, runNonInteractive(t, inst, prng))
}

func TestBoundaryValues(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	base := newInstance(t, k256.NewCurve(), 4, 2, smallKeyLen, prng)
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
