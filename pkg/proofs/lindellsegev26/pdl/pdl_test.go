package pdl_test

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/pdl"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

type (
	k256Params        = pdl.Parameters[*k256.Point, *k256.Scalar]
	k256Statement     = pdl.Statement[*k256.Point, *k256.Scalar]
	k256Round1Message = pdl.Round1Message[*k256.Point, *k256.Scalar]
	k256Round2Message = pdl.Round2Message[*k256.Point, *k256.Scalar]
	k256Proof         = pdl.Proof[*k256.Point, *k256.Scalar]
	k256Verifier      = pdl.Verifier[*k256.Point, *k256.Scalar]
)

func TestParameters(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()

	params, err := pdl.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 128, 2)
	require.NoError(t, err)
	require.Equal(t, 128, params.DigitBits())
	require.Equal(t, 2, params.Count())
	require.Equal(t, 256, params.Length())
	again, err := pdl.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 128, 2)
	require.NoError(t, err)
	require.Equal(t, params.Bytes(), again.Bytes())
	_, err = pdl.NewParameters[*k256.Point, *k256.Scalar](nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument)
}

func TestStatementAndWitnessValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, 4, 2, smallKeyLen, prng)

	_, err := pdl.NewStatement(nil, inst.statement.Ciphertext(), inst.statement.Point())
	require.ErrorIs(t, err, pdl.ErrInvalidArgument)
	_, err = pdl.NewStatement(inst.publicKey, nil, inst.statement.Point())
	require.ErrorIs(t, err, pdl.ErrInvalidArgument)
	_, err = pdl.NewStatement[*k256.Point, *k256.Scalar](inst.publicKey, inst.statement.Ciphertext(), nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument)
	_, err = pdl.NewWitness(nil, nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument)
	_, err = pdl.NewProver(inst.params, nil, inst.witness, prng)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument)
	_, err = pdl.NewProver(inst.params, inst.statement, inst.witness, nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument, "prover needs a prng")
	_, err = pdl.NewVerifier(inst.params, inst.statement, nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument, "verifier needs a prng")

	t.Run("value out of range", func(t *testing.T) {
		t.Parallel()
		prng := pcg.NewRandomised()
		tooLarge := newInstanceWithValue(t, inst.params, inst.publicKey, num.N().One().Lsh(uint(inst.params.Length())), prng)
		_, err := pdl.NewProver(inst.params, tooLarge.statement, tooLarge.witness, prng)
		require.ErrorIs(t, err, pdl.ErrValidationFailed)
	})
	t.Run("witness does not open the ciphertext", func(t *testing.T) {
		t.Parallel()
		prng := pcg.NewRandomised()
		other := newInstanceWithValue(t, inst.params, inst.publicKey, num.N().One(), prng)
		mixed, err := pdl.NewStatement(inst.publicKey, inst.statement.Ciphertext(), other.statement.Point())
		require.NoError(t, err)
		_, err = pdl.NewProver(inst.params, mixed, other.witness, prng)
		require.ErrorIs(t, err, pdl.ErrValidationFailed)
	})
	t.Run("witness is not the discrete logarithm", func(t *testing.T) {
		t.Parallel()
		prng := pcg.NewRandomised()
		other := newInstanceWithValue(t, inst.params, inst.publicKey, num.N().One(), prng)
		mixed, err := pdl.NewStatement(inst.publicKey, other.statement.Ciphertext(), inst.statement.Point())
		require.NoError(t, err)
		_, err = pdl.NewProver(inst.params, mixed, other.witness, prng)
		require.ErrorIs(t, err, pdl.ErrValidationFailed)
	})
	t.Run("modulus too small", func(t *testing.T) {
		t.Parallel()
		prng := pcg.NewRandomised()
		wide, err := pdl.ExtractParameters(hagrid.NewTranscript("pdl-params"), "test", curve, 128, 2)
		require.NoError(t, err)
		secretKey, err := paillier.SampleSecretKey(smallKeyLen, prng)
		require.NoError(t, err)
		small := newInstanceWithValue(t, wide, secretKey.Public(), num.N().One(), prng)
		_, err = pdl.NewVerifier(wide, small.statement, prng)
		require.ErrorIs(t, err, pdl.ErrValidationFailed, "512 bits are below q·2^(256+80+1)")
		_, err = pdl.NewProver(wide, small.statement, small.witness, prng)
		require.ErrorIs(t, err, pdl.ErrValidationFailed)
	})
}

// exchange runs a fresh prover and verifier through the first two moves:
// the prover's (c_r, R), optionally tampered with before the verifier sees
// it, the verifier's challenge and the prover's round 2 message. The
// verifier may be given a statement other than the prover's.
func exchange(t *testing.T, inst *instance[*k256.Point, *k256.Scalar], verifierStatement *k256Statement, tamper func(*k256Round1Message) *k256Round1Message, prng io.Reader) (*k256Verifier, *k256Round2Message) {
	t.Helper()
	prover, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	verifier, err := pdl.NewVerifier(inst.params, verifierStatement, prng)
	require.NoError(t, err)
	first, err := prover.Round1()
	require.NoError(t, err)
	if tamper != nil {
		first = tamper(first)
	}
	challenge, err := verifier.Round1(first)
	require.NoError(t, err)
	round2, err := prover.Round2(challenge)
	require.NoError(t, err)
	return verifier, round2
}

func TestInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, 4, 2, smallKeyLen, prng)
	publicKey := inst.publicKey
	one, err := paillier.NewPlaintext(publicKey.PlaintextGroup().One())
	require.NoError(t, err)
	order, err := num.N().FromCardinal(curve.ScalarField().Order())
	require.NoError(t, err)
	// responseBound is q·2^(τ·m+κs), the largest accepted z.
	responseBound := order.Lsh(uint(inst.params.Length() + base.StatisticalSecurityBits))

	// withResponse replaces (z, r_z) in a round 2 message.
	withResponse := func(t *testing.T, round2 *k256Round2Message, integer *num.Nat, nonce *paillier.Nonce) *k256Round2Message {
		t.Helper()
		response, err := pdl.NewResponse(integer, nonce)
		require.NoError(t, err)
		tampered, err := pdl.NewRound2Message(response, round2.Range())
		require.NoError(t, err)
		return tampered
	}

	t.Run("honest", func(t *testing.T) {
		t.Parallel()
		verifier, round2 := exchange(t, inst, inst.statement, nil, pcg.NewRandomised())
		_, err := verifier.Round2(round2)
		require.NoError(t, err)
	})
	t.Run("modified R", func(t *testing.T) {
		t.Parallel()
		verifier, round2 := exchange(t, inst, inst.statement, func(first *k256Round1Message) *k256Round1Message {
			tampered, err := pdl.NewRound1Message(first.Ciphertext(), first.Point().Op(curve.Generator()))
			require.NoError(t, err)
			return tampered
		}, pcg.NewRandomised())
		_, err := verifier.Round2(round2)
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
	t.Run("modified c_r", func(t *testing.T) {
		t.Parallel()
		verifier, round2 := exchange(t, inst, inst.statement, func(first *k256Round1Message) *k256Round1Message {
			shifted, err := publicKey.Shift(first.Ciphertext(), one)
			require.NoError(t, err)
			tampered, err := pdl.NewRound1Message(shifted, first.Point())
			require.NoError(t, err)
			return tampered
		}, pcg.NewRandomised())
		_, err := verifier.Round2(round2)
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
	t.Run("modified z", func(t *testing.T) {
		t.Parallel()
		verifier, round2 := exchange(t, inst, inst.statement, nil, pcg.NewRandomised())
		_, err := verifier.Round2(withResponse(t, round2, round2.Response().Integer().Increment(), round2.Response().Nonce()))
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
	t.Run("z above the bound", func(t *testing.T) {
		t.Parallel()
		verifier, round2 := exchange(t, inst, inst.statement, nil, pcg.NewRandomised())
		_, err := verifier.Round2(withResponse(t, round2, responseBound.Increment(), round2.Response().Nonce()))
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
	t.Run("modified r_z", func(t *testing.T) {
		t.Parallel()
		prng := pcg.NewRandomised()
		verifier, round2 := exchange(t, inst, inst.statement, nil, prng)
		other, err := publicKey.SampleNonce(prng)
		require.NoError(t, err)
		nonce, err := publicKey.NonceOp(round2.Response().Nonce(), other)
		require.NoError(t, err)
		_, err = verifier.Round2(withResponse(t, round2, round2.Response().Integer(), nonce))
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
	t.Run("different point", func(t *testing.T) {
		t.Parallel()
		statement, err := pdl.NewStatement(publicKey, inst.statement.Ciphertext(), inst.statement.Point().Op(curve.Generator()))
		require.NoError(t, err)
		verifier, round2 := exchange(t, inst, statement, nil, pcg.NewRandomised())
		_, err = verifier.Round2(round2)
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
	t.Run("different ciphertext", func(t *testing.T) {
		t.Parallel()
		shifted, err := publicKey.Shift(inst.statement.Ciphertext(), one)
		require.NoError(t, err)
		statement, err := pdl.NewStatement(publicKey, shifted, inst.statement.Point())
		require.NoError(t, err)
		verifier, round2 := exchange(t, inst, statement, nil, pcg.NewRandomised())
		_, err = verifier.Round2(round2)
		require.ErrorIs(t, err, pdl.ErrVerificationFailed)
	})
}

func TestRoundOrder(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, 4, 2, smallKeyLen, prng)

	fresh, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := fresh.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	prover, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	_, err = prover.Round2(nil)
	require.ErrorIs(t, err, pdl.ErrRound, "Round2 before Round1")
	_, err = prover.Round3(nil)
	require.ErrorIs(t, err, pdl.ErrRound, "Round3 before Round1")
	_, err = prover.RoundN(field.One())
	require.ErrorIs(t, err, pdl.ErrRound)
	_, err = prover.RoundFinal(field.One())
	require.ErrorIs(t, err, pdl.ErrRound)
	first, err := prover.Round1()
	require.NoError(t, err)
	_, err = prover.Round1()
	require.ErrorIs(t, err, pdl.ErrRound, "Round1 twice")
	_, err = prover.ProveNonInteractively(hagrid.NewTranscript("late"))
	require.ErrorIs(t, err, pdl.ErrRound, "non-interactive proving on a used prover")
	_, err = prover.Round2([]byte{1, 2, 3})
	require.ErrorIs(t, err, pdl.ErrInvalidArgument, "wrong challenge length")

	verifier, err := pdl.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	_, err = verifier.Round2(nil)
	require.ErrorIs(t, err, pdl.ErrRound, "Round2 before Round1")
	_, err = verifier.Round3(nil)
	require.ErrorIs(t, err, pdl.ErrRound, "Round3 before Round1")
	_, err = verifier.RoundN(nil)
	require.ErrorIs(t, err, pdl.ErrRound)
	require.ErrorIs(t, verifier.Verify(nil), pdl.ErrRound)
	_, err = verifier.Round1(nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument, "nil round 1 message")
	_, err = verifier.Round1(first)
	require.NoError(t, err)
	_, err = verifier.Round1(first)
	require.ErrorIs(t, err, pdl.ErrRound, "Round1 twice")
	require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("late"), proof), pdl.ErrRound, "non-interactive verification on a used verifier")
	_, err = verifier.Round2(nil)
	require.ErrorIs(t, err, pdl.ErrInvalidArgument, "nil message")
}

func TestNonInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, 4, 2, smallKeyLen, prng)

	prover, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verify := func(t *testing.T, params *k256Params, statement *k256Statement, proof *k256Proof) error {
		t.Helper()
		verifier, err := pdl.NewVerifier(params, statement, pcg.NewRandomised())
		require.NoError(t, err)
		return verifier.VerifyNonInteractively(sessionTape(), proof)
	}
	require.NoError(t, verify(t, inst.params, inst.statement, proof))

	t.Run("different transcript context", func(t *testing.T) {
		t.Parallel()
		verifier, err := pdl.NewVerifier(inst.params, inst.statement, pcg.NewRandomised())
		require.NoError(t, err)
		require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("pdl-session"), proof), pdl.ErrVerificationFailed)
	})
	t.Run("different parameters", func(t *testing.T) {
		t.Parallel()
		params, err := pdl.ExtractParameters(hagrid.NewTranscript("pdl-params"), "other", curve, 4, 2)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, params, inst.statement, proof), pdl.ErrVerificationFailed)
	})
	t.Run("different point", func(t *testing.T) {
		t.Parallel()
		statement, err := pdl.NewStatement(inst.publicKey, inst.statement.Ciphertext(), inst.statement.Point().Op(curve.Generator()))
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, statement, proof), pdl.ErrVerificationFailed)
	})
	t.Run("modified response", func(t *testing.T) {
		t.Parallel()
		response, err := pdl.NewResponse(proof.Response().Integer().Increment(), proof.Response().Nonce())
		require.NoError(t, err)
		tampered, err := pdl.NewProof(proof.First(), response, proof.RangeProof())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), pdl.ErrVerificationFailed)
	})
	t.Run("modified range proof", func(t *testing.T) {
		t.Parallel()
		rangeProof := proof.RangeProof()
		digits := rangeProof.Digits()
		shifted, err := pedersencom.NewCommitment[*k256.Point, *k256.Scalar](digits[0].Value().Op(curve.Generator()))
		require.NoError(t, err)
		digits[0] = shifted
		tamperedRange, err := paillierrange.NewProof(digits, rangeProof.Commitment(), rangeProof.Response(), rangeProof.RangeProof())
		require.NoError(t, err)
		tampered, err := pdl.NewProof(proof.First(), proof.Response(), tamperedRange)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), pdl.ErrVerificationFailed)
	})
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, 8, 4, smallKeyLen, prng)

	prover, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	paramsData, err := serde.MarshalCBOR(inst.params)
	require.NoError(t, err)
	params, err := serde.UnmarshalCBOR[*k256Params](paramsData)
	require.NoError(t, err)
	require.Equal(t, inst.params.Bytes(), params.Bytes())

	statementData, err := serde.MarshalCBOR(inst.statement)
	require.NoError(t, err)
	statement, err := serde.UnmarshalCBOR[*k256Statement](statementData)
	require.NoError(t, err)
	require.Equal(t, inst.statement.Bytes(), statement.Bytes())

	proofData, err := serde.MarshalCBOR(proof)
	require.NoError(t, err)
	decoded, err := serde.UnmarshalCBOR[*k256Proof](proofData)
	require.NoError(t, err)
	require.Equal(t, proof.Bytes(), decoded.Bytes())

	verifier, err := pdl.NewVerifier(params, statement, prng)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), decoded))

	// Interactive messages.
	interactive, err := pdl.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	first, err := interactive.Round1()
	require.NoError(t, err)
	firstData, err := serde.MarshalCBOR(first)
	require.NoError(t, err)
	decodedFirst, err := serde.UnmarshalCBOR[*k256Round1Message](firstData)
	require.NoError(t, err)
	require.Equal(t, first.Bytes(), decodedFirst.Bytes())

	interactiveVerifier, err := pdl.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	challenge, err := interactiveVerifier.Round1(decodedFirst)
	require.NoError(t, err)
	round2, err := interactive.Round2(challenge)
	require.NoError(t, err)
	round2Data, err := serde.MarshalCBOR(round2)
	require.NoError(t, err)
	decodedRound2, err := serde.UnmarshalCBOR[*k256Round2Message](round2Data)
	require.NoError(t, err)
	require.Equal(t, round2.Response().Bytes(), decodedRound2.Response().Bytes())
	_, err = interactiveVerifier.Round2(decodedRound2)
	require.NoError(t, err)
}
