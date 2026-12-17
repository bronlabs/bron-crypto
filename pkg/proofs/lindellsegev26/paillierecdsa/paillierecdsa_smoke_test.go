package paillierecdsa_test

import (
	"io"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	session_testutils "github.com/bronlabs/bron-crypto/pkg/mpc/session/testutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierecdsa"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
)

func _() {
	var (
		_ sigma.Statement  = (*paillierecdsa.Statement[*k256.Point, *k256.Scalar])(nil)
		_ sigma.Witness    = (*paillierecdsa.Witness[*k256.Scalar])(nil)
		_ sigma.Commitment = (*paillierecdsa.Commitment[*k256.Point, *k256.Scalar])(nil)
		_ sigma.State      = (*paillierecdsa.State)(nil)
		_ sigma.Response   = (*paillierecdsa.Response)(nil)
		_ sigma.Protocol[
			*paillierecdsa.Statement[*k256.Point, *k256.Scalar],
			*paillierecdsa.Witness[*k256.Scalar],
			*paillierecdsa.Commitment[*k256.Point, *k256.Scalar],
			*paillierecdsa.State,
			*paillierecdsa.Response,
		] = (*paillierecdsa.Protocol[*k256.Point, *k256.Scalar])(nil)
	)
}

// The Paillier modulus must exceed q³·2^(2κs+κc+3), about 1059 bits for a
// 256-bit curve; the ring-Pedersen modulus only needs to be large enough for
// binding, which the tests do not rely on.
const (
	paillierKeyLen = 1280
	pedersenKeyLen = 1024
)

// commitmentKey is one ring-Pedersen key shared by every test, since safe
// primes are slow to sample.
var commitmentKey = sync.OnceValues(func() (*intcom.CommitmentKey, error) {
	return intcom.SampleCommitmentKey(pedersenKeyLen, pcg.NewRandomised())
})

// instance bundles everything an honest prover and verifier need for one run.
type instance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	protocol  *paillierecdsa.Protocol[E, S]
	secretKey *paillier.SecretKey
	statement *paillierecdsa.Statement[E, S]
	witness   *paillierecdsa.Witness[S]
	// expected is k2⁻¹·(m' + r·(x1 + x2)) mod q, what c must decrypt to.
	expected S
}

func newProtocol[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], field algebra.PrimeField[S], prng io.Reader) *paillierecdsa.Protocol[E, S] {
	tb.Helper()
	key, err := commitmentKey()
	require.NoError(tb, err)
	// The paper's setting: c'_key = r ⊙ c_key encrypts r·x1 < q².
	order, err := num.Z().FromCardinal(field.Order())
	require.NoError(tb, err)
	protocol, err := paillierecdsa.NewProtocol(group, field, key, order.Square(), prng)
	require.NoError(tb, err)
	return protocol
}

func newInstance[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S], field algebra.PrimeField[S], keyLen uint, prng io.Reader) *instance[E, S] {
	tb.Helper()
	protocol := newProtocol(tb, group, field, prng)
	secretKey, err := paillier.SampleSecretKey(keyLen, prng)
	require.NoError(tb, err)
	publicKey := secretKey.Public()

	// P1's key share and its encryption.
	x1, err := field.Random(prng)
	require.NoError(tb, err)
	x1Nat, err := num.N().FromBytes(x1.Bytes())
	require.NoError(tb, err)
	x1Plaintext, err := paillier.NewPlaintextFromNat(x1Nat, publicKey.PlaintextGroup().Modulus())
	require.NoError(tb, err)
	keyNonce, err := publicKey.SampleNonce(prng)
	require.NoError(tb, err)
	keyCiphertext, err := publicKey.EncryptWithNonce(x1Plaintext, keyNonce)
	require.NoError(tb, err)

	// P2's shares, the digest and the signature value.
	k2 := randomNonZero(tb, field, prng)
	x2, err := field.Random(prng)
	require.NoError(tb, err)
	message, err := field.Random(prng)
	require.NoError(tb, err)
	r := randomNonZero(tb, field, prng)
	noncePoint := group.Generator().ScalarOp(k2)
	sharePoint := group.Generator().ScalarOp(x2)

	inverseNonce, err := k2.TryInv()
	require.NoError(tb, err)
	mask, err := num.N().Random(num.N().Zero(), protocol.MaskBound().Abs(), prng)
	require.NoError(tb, err)
	nonce, err := publicKey.SampleNonce(prng)
	require.NoError(tb, err)
	witness, err := paillierecdsa.NewWitness(inverseNonce, inverseNonce.Mul(x2), mask, nonce)
	require.NoError(tb, err)
	scaledKeyCiphertext, err := paillierecdsa.CombineCiphertexts(publicKey, []*paillier.Ciphertext{keyCiphertext}, []S{r})
	require.NoError(tb, err)
	ciphertext, err := paillierecdsa.EncryptPartialSignature(publicKey, scaledKeyCiphertext, message, r, witness)
	require.NoError(tb, err)
	statement, err := paillierecdsa.NewStatement(publicKey, scaledKeyCiphertext, ciphertext, sharePoint, message, r, noncePoint)
	require.NoError(tb, err)
	return &instance[E, S]{
		protocol:  protocol,
		secretKey: secretKey,
		statement: statement,
		witness:   witness,
		expected:  inverseNonce.Mul(message.Add(r.Mul(x1.Add(x2)))),
	}
}

func randomNonZero[S algebra.PrimeFieldElement[S]](tb testing.TB, field algebra.PrimeField[S], prng io.Reader) S {
	tb.Helper()
	for {
		value, err := field.Random(prng)
		require.NoError(tb, err)
		if !value.IsZero() {
			return value
		}
	}
}

func randomChallenge(tb testing.TB, prng io.Reader) sigma.ChallengeBytes {
	tb.Helper()
	challenge := make([]byte, paillierecdsa.ChallengeBytesLength)
	_, err := io.ReadFull(prng, challenge)
	require.NoError(tb, err)
	return challenge
}

func TestDirectHappyPath_K256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)

	commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
	require.NoError(t, err)
	challenge := randomChallenge(t, prng)
	response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
	require.NoError(t, err)
	require.NoError(t, inst.protocol.Verify(inst.statement, commitment, challenge, response))
}

func TestInteractiveHappyPath_P256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := p256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)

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

func TestFiatShamirHappyPath_K256(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)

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
}

// TestPartialSignatureDecrypts checks that the ciphertext the honest prover
// proves is the one P1 expects: after centred decoding it reduces to
// k2⁻¹·(m' + r·(x1 + x2)) modulo q.
func TestPartialSignatureDecrypts(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)

	plaintext, err := inst.secretKey.Decrypt(inst.statement.Ciphertext())
	require.NoError(t, err)
	integer := plaintext.Normalise()
	require.False(t, integer.IsNegative())
	reduced, err := curve.ScalarField().FromBytesBEReduce(integer.Abs().BytesBE())
	require.NoError(t, err)
	require.True(t, reduced.Equal(inst.expected))
}
