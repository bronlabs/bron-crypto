package aggrange_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/aggrange"
	"github.com/bronlabs/bron-crypto/pkg/proofs/bpplus/wip"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

type (
	k256Params    = aggrange.Parameters[*k256.Point, *k256.Scalar]
	k256Statement = aggrange.Statement[*k256.Point, *k256.Scalar]
	k256Proof     = aggrange.Proof[*k256.Point, *k256.Scalar]
)

func TestParametersValidation(t *testing.T) {
	t.Parallel()
	curve := k256.NewCurve()

	params, err := aggrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 4, 2)
	require.NoError(t, err)
	require.Equal(t, 4, params.DigitBits())
	require.Equal(t, 2, params.Count())
	require.Equal(t, 8, params.Length())
	require.Equal(t, 8, params.WIP().Length())
	digitKey, err := params.DigitCommitmentKey()
	require.NoError(t, err)
	require.True(t, digitKey.G().Equal(curve.Generator()), "values are committed on the canonical generator")
	require.True(t, digitKey.H().Equal(params.WIP().H()))

	again, err := aggrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 4, 2)
	require.NoError(t, err)
	require.Equal(t, params.Bytes(), again.Bytes())

	_, err = aggrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 3, 2)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "6 is not a power of two")
	_, err = aggrange.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 0, 2)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument)

	wipParams, err := wip.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 8)
	require.NoError(t, err)
	_, err = aggrange.NewParameters(wipParams, 2, 2)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "digit width times count must equal the wip length")
	_, err = aggrange.NewParameters(wipParams, 8, 1)
	require.NoError(t, err)
	_, err = aggrange.NewParameters[*k256.Point, *k256.Scalar](nil, 4, 2)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument)

	wide, err := wip.ExtractParameters(hagrid.NewTranscript("params"), "label", curve, 256)
	require.NoError(t, err)
	_, err = aggrange.NewParameters(wide, 256, 1)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "digit width must be below the field bit length")
	_, err = aggrange.NewParameters(wide, 128, 2)
	require.NoError(t, err)
}

func TestWitnessAndStatementValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, 4, 2, prng)

	_, err := aggrange.NewWitness([]*k256.Scalar{field.One()}, []*k256.Scalar{field.One(), field.One()})
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "mismatched lengths")
	_, err = aggrange.NewWitness[*k256.Scalar](nil, nil)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "empty witness")

	tooLarge, err := aggrange.NewWitness([]*k256.Scalar{field.FromUint64(16), field.One()}, []*k256.Scalar{field.One(), field.One()})
	require.NoError(t, err)
	_, err = aggrange.Commit(inst.params, tooLarge)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "16 does not fit in 4 bits")
	_, err = aggrange.NewProver(inst.params, inst.statement, tooLarge, prng)
	require.ErrorIs(t, err, aggrange.ErrValidationFailed, "16 does not fit in 4 bits")

	largest, err := aggrange.NewWitness([]*k256.Scalar{field.FromUint64(15), field.Zero()}, []*k256.Scalar{field.One(), field.One()})
	require.NoError(t, err)
	statement, err := aggrange.Commit(inst.params, largest)
	require.NoError(t, err, "15 and 0 fit in 4 bits")
	require.Equal(t, 2, statement.Count())

	wrongOpening, err := aggrange.NewWitness([]*k256.Scalar{field.One(), field.One()}, []*k256.Scalar{field.One(), field.One()})
	require.NoError(t, err)
	_, err = aggrange.NewProver(inst.params, inst.statement, wrongOpening, prng)
	require.ErrorIs(t, err, aggrange.ErrValidationFailed, "witness must open the statement")

	single, err := aggrange.NewStatement(inst.statement.Commitments()[:1])
	require.NoError(t, err)
	_, err = aggrange.NewVerifier(inst.params, single, nil)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "statement count must match the parameters")
	_, err = aggrange.NewStatement[*k256.Point, *k256.Scalar](nil)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument)
	_, err = aggrange.NewProver(inst.params, inst.statement, inst.witness, nil)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "prover needs a prng")
}

func TestRoundOrder(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, 4, 2, prng)
	challenge, err := aggrange.NewChallenge(field.One(), field.One())
	require.NoError(t, err)

	prover, err := aggrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	_, err = prover.Round2(challenge)
	require.ErrorIs(t, err, aggrange.ErrRound, "Round2 before Round1")
	_, err = prover.RoundN(field.One())
	require.ErrorIs(t, err, aggrange.ErrRound, "RoundN before the reduction")
	_, err = prover.RoundFinal(field.One())
	require.ErrorIs(t, err, aggrange.ErrRound, "RoundFinal before the reduction")
	bitCommitment, err := prover.Round1()
	require.NoError(t, err)
	_, err = prover.Round1()
	require.ErrorIs(t, err, aggrange.ErrRound, "Round1 twice")
	_, err = prover.ProveNonInteractively(hagrid.NewTranscript("late"))
	require.ErrorIs(t, err, aggrange.ErrRound, "non-interactive proving on a used prover")
	_, err = prover.Round2(nil)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "nil challenge")
	_, err = aggrange.NewChallenge(field.Zero(), field.One())
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "zero challenge")

	verifier, err := aggrange.NewVerifier(inst.params, inst.statement, prng)
	require.NoError(t, err)
	_, err = verifier.RoundN(nil)
	require.ErrorIs(t, err, aggrange.ErrRound, "RoundN before Round1")
	require.ErrorIs(t, verifier.Verify(nil), aggrange.ErrRound, "Verify before Round1")
	_, err = verifier.Round1(nil)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "nil bit commitment")
	_, err = verifier.Round1(bitCommitment)
	require.NoError(t, err)
	_, err = verifier.Round1(bitCommitment)
	require.ErrorIs(t, err, aggrange.ErrRound, "Round1 twice")

	noPRNG, err := aggrange.NewVerifier(inst.params, inst.statement, nil)
	require.NoError(t, err)
	_, err = noPRNG.Round1(bitCommitment)
	require.ErrorIs(t, err, aggrange.ErrInvalidArgument, "interactive round without a prng")
}

func TestNonInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, 4, 2, prng)

	prover, err := aggrange.NewProver(inst.params, inst.statement, inst.witness, prng)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verify := func(t *testing.T, params *k256Params, statement *k256Statement, proof *k256Proof) error {
		t.Helper()
		verifier, err := aggrange.NewVerifier(params, statement, nil)
		require.NoError(t, err)
		return verifier.VerifyNonInteractively(sessionTape(), proof)
	}
	require.NoError(t, verify(t, inst.params, inst.statement, proof))

	t.Run("different transcript context", func(t *testing.T) {
		t.Parallel()
		verifier, err := aggrange.NewVerifier(inst.params, inst.statement, nil)
		require.NoError(t, err)
		require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("aggrange-session"), proof), aggrange.ErrVerificationFailed)
	})
	t.Run("different parameters", func(t *testing.T) {
		t.Parallel()
		params, err := aggrange.ExtractParameters(hagrid.NewTranscript("aggrange-params"), "other", curve, 4, 2)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, params, inst.statement, proof), aggrange.ErrVerificationFailed)
	})
	t.Run("different statement", func(t *testing.T) {
		t.Parallel()
		commitments := inst.statement.Commitments()
		shifted, err := pedersencom.NewCommitment[*k256.Point, *k256.Scalar](commitments[1].Value().Op(curve.Generator()))
		require.NoError(t, err)
		commitments[1] = shifted
		statement, err := aggrange.NewStatement(commitments)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, statement, proof), aggrange.ErrVerificationFailed)
	})
	t.Run("modified bit commitment", func(t *testing.T) {
		t.Parallel()
		bitCommitment, err := aggrange.NewBitCommitment[*k256.Point, *k256.Scalar](proof.BitCommitment().A().Op(curve.Generator()))
		require.NoError(t, err)
		tampered, err := aggrange.NewProof(bitCommitment, proof.Inner())
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), aggrange.ErrVerificationFailed)
	})
	t.Run("modified inner response", func(t *testing.T) {
		t.Parallel()
		inner := proof.Inner()
		response, err := wip.NewBaseResponse(inner.Response().RPrime().Add(field.One()), inner.Response().SPrime(), inner.Response().DeltaPrime())
		require.NoError(t, err)
		innerTampered, err := wip.NewProof(inner.Reductions(), inner.Base(), response)
		require.NoError(t, err)
		tampered, err := aggrange.NewProof(proof.BitCommitment(), innerTampered)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, inst.params, inst.statement, tampered), aggrange.ErrVerificationFailed)
	})
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, 8, 4, prng)

	prover, err := aggrange.NewProver(inst.params, inst.statement, inst.witness, prng)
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

	verifier, err := aggrange.NewVerifier(params, statement, nil)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyNonInteractively(sessionTape(), decoded))

	challenge, err := aggrange.NewChallenge(field.FromUint64(3), field.FromUint64(7))
	require.NoError(t, err)
	challengeData, err := serde.MarshalCBOR(challenge)
	require.NoError(t, err)
	decodedChallenge, err := serde.UnmarshalCBOR[*aggrange.Challenge[*k256.Scalar]](challengeData)
	require.NoError(t, err)
	require.Equal(t, challenge.Bytes(), decodedChallenge.Bytes())
}
