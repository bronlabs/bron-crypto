package paillierrange_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/nt"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/znstar"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/aggrange"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

type (
	k256Params        = paillierrange.Parameters[*k256.Point, *k256.Scalar]
	k256Proof         = paillierrange.Proof[*k256.Point, *k256.Scalar]
	k256Round1Message = paillierrange.Round1Message[*k256.Point, *k256.Scalar]
	k256Round2Message = paillierrange.Round2Message[*k256.Point, *k256.Scalar]
	k256Challenge     = paillierrange.Challenge[*k256.Scalar]
)

func TestParametersValidation(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()

	params, err := paillierrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 128, 2)
	require.NoError(t, err)
	require.Equal(t, 128, params.DigitBits())
	require.Equal(t, 2, params.Count())
	require.Equal(t, 256, params.Length())
	require.Equal(t, 128+16+80+4, params.MaskBits(), "τ + ℓ + κs + ⌈log2(t·m)⌉")
	require.Equal(t, 128+params.MaskBits()+2, params.MinModulusBits())
	require.True(t, params.DigitCommitmentKey().G().Equal(curve.Generator()), "digits are committed on the canonical generator")
	require.True(t, params.DigitCommitmentKey().H().Equal(params.Range().WIP().H()))

	again, err := paillierrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 128, 2)
	require.NoError(t, err)
	require.Equal(t, params.Bytes(), again.Bytes())

	_, err = paillierrange.NewParameters[*k256.Point, *k256.Scalar](nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument)
	_, err = paillierrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 3, 2)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "τ·m must be a power of two")
}

func TestStatementAndWitnessValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, 4, 2, testKeyLen, prng)

	_, err := paillierrange.NewStatement(nil, inst.statement.Ciphertext())
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument)
	_, err = paillierrange.NewStatement(inst.publicKey, nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument)
	_, err = paillierrange.NewWitness(nil, nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument)
	_, err = paillierrange.NewProver(inst.params, inst.statement, inst.witness, nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "prover needs a prng")
	_, err = paillierrange.NewVerifier(inst.params, inst.statement, nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "verifier needs a prng for the batched check")

	t.Run("value out of range", func(t *testing.T) {
		t.Parallel()
		tooLarge := newInstanceWithValue(t, inst.params, inst.publicKey, num.N().One().Lsh(uint(inst.params.Length())), prng)
		_, err := paillierrange.NewProver(inst.params, tooLarge.statement, tooLarge.witness, prng)
		require.ErrorIs(t, err, paillierrange.ErrValidationFailed, "2^(τ·m) is out of range")
	})
	t.Run("witness does not open the ciphertext", func(t *testing.T) {
		t.Parallel()
		other := newInstanceWithValue(t, inst.params, inst.publicKey, num.N().One(), prng)
		_, err := paillierrange.NewProver(inst.params, inst.statement, other.witness, prng)
		require.ErrorIs(t, err, paillierrange.ErrValidationFailed)
	})
	t.Run("modulus too small", func(t *testing.T) {
		t.Parallel()
		wide, err := paillierrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 128, 2)
		require.NoError(t, err)
		secretKey, err := paillier.SampleSecretKey(256, prng)
		require.NoError(t, err)
		require.Less(t, 256, wide.MinModulusBits())
		small := newInstanceWithValue(t, wide, secretKey.Public(), num.N().One(), prng)
		_, err = paillierrange.NewVerifier(wide, small.statement, prng)
		require.ErrorIs(t, err, paillierrange.ErrValidationFailed)
		_, err = paillierrange.NewProver(wide, small.statement, small.witness, prng)
		require.ErrorIs(t, err, paillierrange.ErrValidationFailed)
	})
	t.Run("modulus with a small prime factor", func(t *testing.T) {
		t.Parallel()
		p, _, err := nt.GeneratePrimePair(num.NPlus(), 1024, prng)
		require.NoError(t, err)
		// 65521 is the largest prime below 2^16.
		small, err := num.NPlus().FromBytesBE([]byte{0xff, 0xf1})
		require.NoError(t, err)
		n := small.Mul(p)
		group, err := znstar.NewPaillierGroupOfUnknownOrder(n.Square(), n)
		require.NoError(t, err)
		publicKey, err := paillier.NewPublicKey(group)
		require.NoError(t, err)
		smallFactor := newInstanceWithValue(t, inst.params, publicKey, num.N().One(), prng)
		_, err = paillierrange.NewVerifier(inst.params, smallFactor.statement, prng)
		require.ErrorIs(t, err, paillierrange.ErrValidationFailed)
		_, err = paillierrange.NewProver(inst.params, smallFactor.statement, smallFactor.witness, prng)
		require.ErrorIs(t, err, paillierrange.ErrValidationFailed)
	})
}

func TestRoundOrder(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, 4, 2, testKeyLen, prng)

	fresh, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := fresh.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	_, err = prover.Round2(nil)
	require.ErrorIs(t, err, paillierrange.ErrRound, "Round2 before Round1")
	_, err = prover.RoundN(field.One())
	require.ErrorIs(t, err, paillierrange.ErrRound, "RoundN before Round2")
	_, err = prover.RoundFinal(field.One())
	require.ErrorIs(t, err, paillierrange.ErrRound, "RoundFinal before Round2")
	round1, err := prover.Round1()
	require.NoError(t, err)
	_, err = prover.Round1()
	require.ErrorIs(t, err, paillierrange.ErrRound, "Round1 twice")
	_, err = prover.ProveNonInteractively(hagrid.NewTranscript("late"))
	require.ErrorIs(t, err, paillierrange.ErrRound, "non-interactive proving on a used prover")
	_, err = prover.Round2(nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "nil challenge")

	verifier, err := paillierrange.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	_, err = verifier.Round2(nil)
	require.ErrorIs(t, err, paillierrange.ErrRound, "Round2 before Round1")
	_, err = verifier.RoundN(nil)
	require.ErrorIs(t, err, paillierrange.ErrRound, "RoundN before Round1")
	require.ErrorIs(t, verifier.Verify(nil), paillierrange.ErrRound, "Verify before Round1")
	_, err = verifier.Round1(nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "nil message")
	_, err = verifier.Round1(round1)
	require.NoError(t, err)
	_, err = verifier.Round1(round1)
	require.ErrorIs(t, err, paillierrange.ErrRound, "Round1 twice")
	require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("late"), proof), paillierrange.ErrRound, "non-interactive verification on a used verifier")
	_, err = verifier.Round2(nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "nil message")

	rangeChallenge, err := aggrange.NewChallenge(field.One(), field.One())
	require.NoError(t, err)
	_, err = paillierrange.NewChallenge([]byte{1, 2, 3}, rangeChallenge)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "wrong challenge length")
	_, err = paillierrange.NewChallenge[*k256.Scalar](make([]byte, 16), nil)
	require.ErrorIs(t, err, paillierrange.ErrInvalidArgument, "nil range challenge")
}

func TestNonInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, 4, 2, testKeyLen, prng)

	prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verify := func(t *testing.T, params *k256Params, statement *paillierrange.Statement, proof *k256Proof) error {
		t.Helper()
		verifier, err := paillierrange.NewVerifier(params, statement, prng)
		require.NoError(t, err)
		return verifier.VerifyNonInteractively(sessionTape(), proof)
	}
	require.NoError(t, verify(t, inst.params, inst.statement, proof))

	t.Run("different transcript context", func(t *testing.T) {
		t.Parallel()
		verifier, err := paillierrange.NewVerifier(inst.params, inst.statement, prng)
		require.NoError(t, err)
		require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("paillierrange-session"), proof), paillierrange.ErrVerificationFailed)
	})
	t.Run("different parameters", func(t *testing.T) {
		t.Parallel()
		params, err := paillierrange.ExtractParameters(hagrid.NewTranscript("paillierrange-params"), "other", curve, 4, 2)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, params, inst.statement, proof), paillierrange.ErrVerificationFailed)
	})
	t.Run("different ciphertext", func(t *testing.T) {
		t.Parallel()
		one, err := paillier.NewPlaintext(inst.publicKey.PlaintextGroup().One())
		require.NoError(t, err)
		shifted, err := inst.publicKey.Shift(inst.statement.Ciphertext(), one)
		require.NoError(t, err)
		statement, err := paillierrange.NewStatement(inst.publicKey, shifted)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, statement, proof), paillierrange.ErrVerificationFailed)
	})
	t.Run("modified digit commitment", func(t *testing.T) {
		t.Parallel()
		digits := proof.Digits()
		shifted, err := pedersencom.NewCommitment[*k256.Point, *k256.Scalar](digits[0].Value().Op(curve.Generator()))
		require.NoError(t, err)
		digits[0] = shifted
		tampered, err := paillierrange.NewProof(digits, proof.Commitment(), proof.Response(), proof.RangeProof())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), paillierrange.ErrVerificationFailed)
	})
	t.Run("modified response integer", func(t *testing.T) {
		t.Parallel()
		integers := proof.Response().Integers()
		integers[0][0] = integers[0][0].Increment()
		response, err := consistency.NewResponse(integers, proof.Response().Scalars(), proof.Response().Nonces())
		require.NoError(t, err)
		tampered, err := paillierrange.NewProof(proof.Digits(), proof.Commitment(), response, proof.RangeProof())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), paillierrange.ErrVerificationFailed)
	})
	t.Run("modified response scalar", func(t *testing.T) {
		t.Parallel()
		scalars := proof.Response().Scalars()
		scalars[consistency.Repetitions-1][1] = scalars[consistency.Repetitions-1][1].Add(field.One())
		response, err := consistency.NewResponse(proof.Response().Integers(), scalars, proof.Response().Nonces())
		require.NoError(t, err)
		tampered, err := paillierrange.NewProof(proof.Digits(), proof.Commitment(), response, proof.RangeProof())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), paillierrange.ErrVerificationFailed, "the batched Pedersen check must catch a single wrong equation")
	})
	t.Run("modified range proof", func(t *testing.T) {
		t.Parallel()
		inner := proof.RangeProof().Inner()
		response, err := wip.NewBaseResponse(inner.Response().RPrime().Add(field.One()), inner.Response().SPrime(), inner.Response().DeltaPrime())
		require.NoError(t, err)
		innerTampered, err := wip.NewProof(inner.Reductions(), inner.Base(), response)
		require.NoError(t, err)
		rangeProof, err := aggrange.NewProof(proof.RangeProof().BitCommitment(), innerTampered)
		require.NoError(t, err)
		tampered, err := paillierrange.NewProof(proof.Digits(), proof.Commitment(), proof.Response(), rangeProof)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), paillierrange.ErrVerificationFailed)
	})
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, 8, 4, testKeyLen, prng)

	prover, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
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
	statement, err := serde.UnmarshalCBOR[*paillierrange.Statement](statementData)
	require.NoError(t, err)
	require.Equal(t, inst.statement.Bytes(), statement.Bytes())

	proofData, err := serde.MarshalCBOR(proof)
	require.NoError(t, err)
	decoded, err := serde.UnmarshalCBOR[*k256Proof](proofData)
	require.NoError(t, err)
	require.Equal(t, proof.Bytes(), decoded.Bytes())

	verifier, err := paillierrange.NewVerifier(params, statement, prng)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), decoded))

	// Interactive messages.
	interactive, err := paillierrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	round1, err := interactive.Round1()
	require.NoError(t, err)
	round1Data, err := serde.MarshalCBOR(round1)
	require.NoError(t, err)
	decodedRound1, err := serde.UnmarshalCBOR[*k256Round1Message](round1Data)
	require.NoError(t, err)
	require.Equal(t, round1.Consistency().Bytes(), decodedRound1.Consistency().Bytes())
	require.True(t, round1.Bits().A().Equal(decodedRound1.Bits().A()))

	interactiveVerifier, err := paillierrange.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	challenge, err := interactiveVerifier.Round1(decodedRound1)
	require.NoError(t, err)
	challengeData, err := serde.MarshalCBOR(challenge)
	require.NoError(t, err)
	decodedChallenge, err := serde.UnmarshalCBOR[*k256Challenge](challengeData)
	require.NoError(t, err)
	require.Equal(t, challenge.Consistency(), decodedChallenge.Consistency())
	require.Equal(t, challenge.Range().Bytes(), decodedChallenge.Range().Bytes())

	round2, err := interactive.Round2(decodedChallenge)
	require.NoError(t, err)
	round2Data, err := serde.MarshalCBOR(round2)
	require.NoError(t, err)
	decodedRound2, err := serde.UnmarshalCBOR[*k256Round2Message](round2Data)
	require.NoError(t, err)
	require.Equal(t, round2.Consistency().Bytes(), decodedRound2.Consistency().Bytes())
	_, err = interactiveVerifier.Round2(decodedRound2)
	require.NoError(t, err)
}
