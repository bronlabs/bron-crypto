package wip_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

type (
	k256Params    = wip.Parameters[*k256.Point, *k256.Scalar]
	k256Statement = wip.Statement[*k256.Point, *k256.Scalar]
	k256Proof     = wip.Proof[*k256.Point, *k256.Scalar]
)

func TestExtractParameters(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()

	first, err := wip.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 8)
	require.NoError(t, err)
	second, err := wip.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 8)
	require.NoError(t, err)
	require.Equal(t, first.Bytes(), second.Bytes(), "extraction must be deterministic")
	require.Equal(t, 8, first.Length())
	require.Equal(t, 3, first.Depth())
	require.Equal(t, 17, first.Key().Length())
	require.True(t, first.G().Equal(curve.Generator()), "g must be the canonical generator")
	require.Len(t, first.GVector(), 8)
	require.Len(t, first.HVector(), 8)

	other, err := wip.ExtractParameters(hagrid.NewTranscript("params"), "other", curve, 8)
	require.NoError(t, err)
	require.NotEqual(t, first.Bytes(), other.Bytes(), "label must domain-separate extraction")

	_, err = wip.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 6)
	require.ErrorIs(t, err, wip.ErrInvalidArgument)
	_, err = wip.ExtractParameters(hagrid.NewTranscript("params"), "", curve, 8)
	require.Error(t, err)
}

func TestNewParametersRejectsBadKeys(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	prng := pcg.NewRandomised()

	_, err := wip.NewParameters[*k256.Point, *k256.Scalar](nil)
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "nil key")

	even, err := vecpedersencom.SampleCommitmentKey(curve, 4, prng)
	require.NoError(t, err)
	_, err = wip.NewParameters(even)
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "key length must be odd")

	notPowerOfTwo, err := vecpedersencom.SampleCommitmentKey(curve, 7, prng)
	require.NoError(t, err)
	_, err = wip.NewParameters(notPowerOfTwo)
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "n = 3 is not a power of two")

	key, err := vecpedersencom.SampleCommitmentKey(curve, 9, prng)
	require.NoError(t, err)
	params, err := wip.NewParameters(key)
	require.NoError(t, err)
	require.Equal(t, 4, params.Length())
	require.Equal(t, 2, params.Depth())
	require.True(t, params.Key().Equal(key))
}

func TestStatementAndWitnessValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, 4, prng)

	_, err := wip.NewStatement(inst.statement.P(), field.Zero())
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "zero weight")
	_, err = wip.NewStatement[*k256.Point, *k256.Scalar](nil, field.One())
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "nil commitment")

	_, err = wip.NewWitness(randomVector(t, field, 4, prng), randomVector(t, field, 2, prng), field.One())
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "mismatched witness lengths")

	_, err = wip.NewWitness(randomVector(t, field, 3, prng), randomVector(t, field, 3, prng), field.One())
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "non power-of-two witness length")

	wrong, err := wip.NewWitness(randomVector(t, field, 4, prng), randomVector(t, field, 4, prng), field.One())
	require.NoError(t, err)
	_, err = wip.NewProver(inst.params, inst.statement, wrong, prng)
	require.ErrorIs(t, err, wip.ErrValidationFailed, "witness must open the statement")

	short, err := wip.NewWitness(randomVector(t, field, 2, prng), randomVector(t, field, 2, prng), field.One())
	require.NoError(t, err)
	_, err = wip.NewProver(inst.params, inst.statement, short, prng)
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "witness length must match the parameters")

	_, err = wip.NewProver(inst.params, inst.statement, inst.witness, nil)
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "prover needs a prng")
}

func TestRoundOrder(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), 4, prng)
	one := curve.ScalarField().One()

	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	_, err = prover.RoundN(one)
	require.ErrorIs(t, err, wip.ErrRound, "Round before Round1")
	_, err = prover.RoundFinal(one)
	require.ErrorIs(t, err, wip.ErrRound, "RoundFinal before Round1")
	message, err := prover.Round1()
	require.NoError(t, err)
	_, err = prover.Round1()
	require.ErrorIs(t, err, wip.ErrRound, "Round1 twice")
	_, err = prover.RoundN(curve.ScalarField().Zero())
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "zero challenge")
	_, err = prover.ProveNonInteractively(hagrid.NewTranscript("late"))
	require.ErrorIs(t, err, wip.ErrRound, "non-interactive proving on a used prover")

	verifier, err := wip.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	require.ErrorIs(t, verifier.Verify(nil), wip.ErrRound, "Verify before any message")
	base, err := wip.NewBaseCommitment(curve.Generator(), curve.Generator())
	require.NoError(t, err)
	baseMessage, err := wip.NewBaseMessage(base)
	require.NoError(t, err)
	_, err = verifier.RoundN(baseMessage)
	require.ErrorIs(t, err, wip.ErrValidationFailed, "base commitment in a reduction round")
	_, err = verifier.RoundN(message)
	require.NoError(t, err)

	noPRNG, err := wip.NewVerifier(inst.params, inst.statement, nil)
	require.NoError(t, err)
	_, err = noPRNG.RoundN(message)
	require.ErrorIs(t, err, wip.ErrInvalidArgument, "interactive round without a prng")
}

func TestInteractiveRejectsInconsistentChallenge(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), 4, prng)
	one := curve.ScalarField().One()

	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	verifier, err := wip.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)

	message, err := prover.Round1()
	require.NoError(t, err)
	challenge, err := verifier.RoundN(message)
	require.NoError(t, err)
	// The prover answers a different challenge than the verifier recorded.
	message, err = prover.RoundN(challenge.Add(one))
	require.NoError(t, err)
	challenge, err = verifier.RoundN(message)
	require.NoError(t, err)
	message, err = prover.RoundN(challenge)
	require.NoError(t, err)
	challenge, err = verifier.RoundN(message)
	require.NoError(t, err)
	response, err := prover.RoundFinal(challenge)
	require.NoError(t, err)
	require.ErrorIs(t, verifier.Verify(response), wip.ErrVerificationFailed)
}

func TestNonInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, 8, prng)
	one := field.One()

	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verify := func(t *testing.T, params *k256Params, statement *k256Statement, proof *k256Proof) error {
		t.Helper()
		verifier, err := wip.NewVerifier(params, statement, nil)
		require.NoError(t, err)
		return verifier.VerifyNonInteractively(sessionTape(), proof)
	}
	require.NoError(t, verify(t, inst.params, inst.statement, proof))

	t.Run("different transcript context", func(t *testing.T) {
		t.Parallel()
		verifier, err := wip.NewVerifier(inst.params, inst.statement, nil)
		require.NoError(t, err)
		require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("wip-session"), proof), wip.ErrVerificationFailed)
	})
	t.Run("different weight", func(t *testing.T) {
		t.Parallel()
		statement, err := wip.NewStatement(inst.statement.P(), inst.statement.Y().Add(one))
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, statement, proof), wip.ErrVerificationFailed)
	})
	t.Run("different commitment", func(t *testing.T) {
		t.Parallel()
		shifted, err := vecpedersencom.NewCommitment[*k256.Point, *k256.Scalar](inst.statement.P().Value().Op(curve.Generator()))
		require.NoError(t, err)
		statement, err := wip.NewStatement(shifted, inst.statement.Y())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, statement, proof), wip.ErrVerificationFailed)
	})
	t.Run("different parameters", func(t *testing.T) {
		t.Parallel()
		params, err := wip.ExtractParameters(hagrid.NewTranscript("wip-params"), "other", curve, 8)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, params, inst.statement, proof), wip.ErrVerificationFailed)
	})
	t.Run("modified response", func(t *testing.T) {
		t.Parallel()
		response, err := wip.NewBaseResponse(proof.Response().RPrime().Add(one), proof.Response().SPrime(), proof.Response().DeltaPrime())
		require.NoError(t, err)
		tampered, err := wip.NewProof(proof.Reductions(), proof.Base(), response)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), wip.ErrVerificationFailed)
	})
	t.Run("swapped reduction", func(t *testing.T) {
		t.Parallel()
		reductions := proof.Reductions()
		swapped, err := wip.NewReduction(reductions[1].R(), reductions[1].L())
		require.NoError(t, err)
		reductions[1] = swapped
		tampered, err := wip.NewProof(reductions, proof.Base(), proof.Response())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), wip.ErrVerificationFailed)
	})
	t.Run("modified base commitment", func(t *testing.T) {
		t.Parallel()
		base, err := wip.NewBaseCommitment(proof.Base().A(), proof.Base().B().Op(curve.Generator()))
		require.NoError(t, err)
		tampered, err := wip.NewProof(proof.Reductions(), base, proof.Response())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), wip.ErrVerificationFailed)
	})
	t.Run("wrong number of reductions", func(t *testing.T) {
		t.Parallel()
		tampered, err := wip.NewProof(proof.Reductions()[:2], proof.Base(), proof.Response())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), wip.ErrVerificationFailed)
	})
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), 8, prng)

	prover, err := wip.NewProver(inst.params, inst.statement, inst.witness, prng)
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

	verifier, err := wip.NewVerifier(params, statement, nil)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), decoded))

	message, err := prover.Round1()
	require.ErrorIs(t, err, wip.ErrRound)
	require.Nil(t, message)
}

func TestProverMessageCBORRequiresExactlyOnePart(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()
	reduction, err := wip.NewReduction(curve.Generator(), curve.Generator().Double())
	require.NoError(t, err)
	message, err := wip.NewReductionMessage(reduction)
	require.NoError(t, err)

	data, err := serde.MarshalCBOR(message)
	require.NoError(t, err)
	decoded, err := serde.UnmarshalCBOR[*wip.ProverMessage[*k256.Point, *k256.Scalar]](data)
	require.NoError(t, err)
	require.NotNil(t, decoded.Reduction())
	require.Nil(t, decoded.Base())
	require.Equal(t, message.Bytes(), decoded.Bytes())

	_, err = wip.NewReductionMessage[*k256.Point, *k256.Scalar](nil)
	require.ErrorIs(t, err, wip.ErrInvalidArgument)
	_, err = wip.NewBaseMessage[*k256.Point, *k256.Scalar](nil)
	require.ErrorIs(t, err, wip.ErrInvalidArgument)
}
