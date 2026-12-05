package consistency_test

import (
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

func _() {
	var (
		_ sigma.Statement  = (*consistency.Statement[*k256.Point, *k256.Scalar])(nil)
		_ sigma.Witness    = (*consistency.Witness[*k256.Scalar])(nil)
		_ sigma.Commitment = (*consistency.Commitment[*k256.Point, *k256.Scalar])(nil)
		_ sigma.State      = (*consistency.State[*k256.Scalar])(nil)
		_ sigma.Response   = (*consistency.Response[*k256.Scalar])(nil)
		_ sigma.Protocol[
			*consistency.Statement[*k256.Point, *k256.Scalar],
			*consistency.Witness[*k256.Scalar],
			*consistency.Commitment[*k256.Point, *k256.Scalar],
			*consistency.State[*k256.Scalar],
			*consistency.Response[*k256.Scalar],
		] = (*consistency.Protocol[*k256.Point, *k256.Scalar])(nil)
	)
}

// testKeyLen is the Paillier modulus length of the tests. It exceeds the
// minimum modulus of every tested shape while keeping key generation fast.
const testKeyLen = 512

// instance bundles everything an honest prover and verifier need for one run.
type instance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	protocol  *consistency.Protocol[E, S]
	publicKey *paillier.PublicKey
	statement *consistency.Statement[E, S]
	witness   *consistency.Witness[S]
}

func newInstance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], digitBits, count int, keyLen uint, prng io.Reader) *instance[E, S] {
	tb.Helper()
	key, err := pedersencom.ExtractCommitmentKey(hagrid.NewTranscript("consistency-key"), "test", group.Generator())
	require.NoError(tb, err)
	protocol, err := consistency.NewProtocol(key, digitBits, count, prng)
	require.NoError(tb, err)
	secretKey, err := paillier.SampleSecretKey(keyLen, prng)
	require.NoError(tb, err)
	value, err := num.N().Random(num.N().Zero(), num.N().One().Lsh(uint(protocol.Length())), prng)
	require.NoError(tb, err)
	return newInstanceWithValue(tb, protocol, secretKey.Public(), value, prng)
}

// newInstanceWithValue encrypts value under publicKey, commits to its digits
// and forms the statement and witness.
func newInstanceWithValue[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, protocol *consistency.Protocol[E, S], publicKey *paillier.PublicKey, value *num.Nat, prng io.Reader) *instance[E, S] {
	tb.Helper()
	nonce, err := publicKey.SampleNonce(prng)
	require.NoError(tb, err)
	plaintext, err := paillier.NewPlaintextFromNat(value, publicKey.PlaintextGroup().Modulus())
	require.NoError(tb, err)
	ciphertext, err := publicKey.EncryptWithNonce(plaintext, nonce)
	require.NoError(tb, err)

	digitScalars, err := protocol.Digits(value)
	require.NoError(tb, err)
	blindings := make([]S, protocol.Count())
	digits := make([]*pedersencom.Commitment[E, S], protocol.Count())
	for j := range protocol.Count() {
		blindings[j], err = protocol.Key().WitnessGroup().Random(prng)
		require.NoError(tb, err)
		message, err := pedersencom.NewMessage(digitScalars[j])
		require.NoError(tb, err)
		witness, err := pedersencom.NewWitness(blindings[j])
		require.NoError(tb, err)
		digits[j], err = protocol.Key().CommitWithWitness(message, witness)
		require.NoError(tb, err)
	}
	statement, err := consistency.NewStatement(publicKey, ciphertext, digits)
	require.NoError(tb, err)
	witness, err := consistency.NewWitness(value, nonce, blindings)
	require.NoError(tb, err)
	return &instance[E, S]{
		protocol:  protocol,
		publicKey: publicKey,
		statement: statement,
		witness:   witness,
	}
}

// randomChallenge samples a verifier challenge.
func randomChallenge(tb testing.TB, prng io.Reader) sigma.ChallengeBytes {
	tb.Helper()
	challenge := make([]byte, consistency.ChallengeBytesLength)
	_, err := io.ReadFull(prng, challenge)
	require.NoError(tb, err)
	return challenge
}

func TestDirectHappyPath(t *testing.T) {
	t.Parallel()
	for _, shape := range [][2]int{{1, 1}, {4, 2}, {16, 4}, {128, 2}} {
		t.Run(shapeName(shape), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			inst := newInstance(t, k256.NewCurve(), shape[0], shape[1], testKeyLen, prng)
			commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
			require.NoError(t, err)
			challenge := randomChallenge(t, prng)
			response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
			require.NoError(t, err)
			require.NoError(t, inst.protocol.Verify(inst.statement, commitment, challenge, response))
		})
	}
}

func TestInteractiveHappyPath(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	inst := newInstance(t, p256.NewCurve(), 16, 4, testKeyLen, prng)

	const proverID = 1
	const verifierID = 2
	quorum := hashset.NewComparable[sharing.ID](proverID, verifierID).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, quorum, prng)

	prover, err := sigma.NewProver(ctxs[proverID], inst.protocol, inst.statement, inst.witness)
	require.NoError(t, err)
	verifier, err := sigma.NewVerifier(ctxs[verifierID], inst.protocol, inst.statement, prng)
	require.NoError(t, err)

	commitment, err := prover.Round1()
	require.NoError(t, err)
	challenge, err := verifier.Round2(commitment)
	require.NoError(t, err)
	response, err := prover.Round3(challenge)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(response))
}

func TestFiatShamirHappyPath(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	inst := newInstance(t, k256.NewCurve(), 128, 2, testKeyLen, prng)

	compiler, err := fiatshamir.NewCompiler(inst.protocol)
	require.NoError(t, err)

	const proverID = 1
	const verifierID = 2
	quorum := hashset.NewComparable[sharing.ID](proverID, verifierID).Freeze()
	ctxs := session_testutils.MakeRandomContexts(t, quorum, prng)

	prover, err := compiler.NewProver(ctxs[proverID])
	require.NoError(t, err)
	verifier, err := compiler.NewVerifier(ctxs[verifierID])
	require.NoError(t, err)

	proof, err := prover.Prove(inst.statement, inst.witness)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(inst.statement, proof))

	proverBytes, err := ctxs[proverID].Transcript().ExtractBytes("sigma", 32)
	require.NoError(t, err)
	verifierBytes, err := ctxs[verifierID].Transcript().ExtractBytes("sigma", 32)
	require.NoError(t, err)
	require.Equal(t, proverBytes, verifierBytes)
}

func TestBoundaryValues(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	base := newInstance(t, k256.NewCurve(), 4, 2, testKeyLen, prng)
	largest, err := num.N().One().Lsh(uint(base.protocol.Length())).Decrement()
	require.NoError(t, err)
	for name, value := range map[string]*num.Nat{"zero": num.N().Zero(), "largest": largest} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inst := newInstanceWithValue(t, base.protocol, base.publicKey, value, prng)
			commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
			require.NoError(t, err)
			challenge := randomChallenge(t, prng)
			response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
			require.NoError(t, err)
			require.NoError(t, inst.protocol.Verify(inst.statement, commitment, challenge, response))
		})
	}
}

func shapeName(shape [2]int) string {
	return fmt.Sprintf("tau=%d,m=%d", shape[0], shape[1])
}
