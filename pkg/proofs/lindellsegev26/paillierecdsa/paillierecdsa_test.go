package paillierecdsa_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierecdsa"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma"
)

type (
	k256Statement  = paillierecdsa.Statement[*k256.Point, *k256.Scalar]
	k256Commitment = paillierecdsa.Commitment[*k256.Point, *k256.Scalar]
)

func TestParameters(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	protocol := newProtocol(t, curve, curve.ScalarField(), prng)

	require.Contains(t, string(protocol.Name()), paillierecdsa.Name)
	require.Equal(t, 16, protocol.GetChallengeBytesLength())
	require.Equal(t, uint(base.ComputationalSecurityBits), protocol.SoundnessError())
	require.Equal(t, uint(2), protocol.SpecialSoundness())
	order, err := num.Z().FromCardinal(curve.Order())
	require.NoError(t, err)
	require.True(t, protocol.KeyBound().Equal(order.Square()))
	require.Equal(t, 2*256+base.StatisticalSecurityBits, protocol.MaskBound().TrueLen(), "(q² + 2q)·2^κs")
	// The exact bound lies between the paper's simplified q³·2^(2κs+κc+3)
	// and that value divided by four.
	paperBound := order.Square().Mul(order).Lsh(2*base.StatisticalSecurityBits + base.ComputationalSecurityBits + 3)
	require.True(t, protocol.ModulusBound().IsLessThanOrEqual(paperBound))
	require.True(t, paperBound.Rsh(2).IsLessThanOrEqual(protocol.ModulusBound()))

	key, err := commitmentKey()
	require.NoError(t, err)
	require.True(t, protocol.BlindingBound().Equal(key.Group().Modulus().Lift().Lsh(2*base.StatisticalSecurityBits+base.ComputationalSecurityBits+1)), "N_ped·2^(2κs+κc+1)")
	_, err = paillierecdsa.NewProtocol[*k256.Point, *k256.Scalar](nil, curve.ScalarField(), key, order, prng)
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
	_, err = paillierecdsa.NewProtocol[*k256.Point, *k256.Scalar](curve, curve.ScalarField(), nil, order, prng)
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
	_, err = paillierecdsa.NewProtocol[*k256.Point, *k256.Scalar](curve, curve.ScalarField(), key, num.Z().Zero(), prng)
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument, "key bound must be positive")
	_, err = paillierecdsa.NewProtocol[*k256.Point, *k256.Scalar](curve, curve.ScalarField(), key, order, nil)
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
}

func TestStatementAndWitnessValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)
	statement, witness, protocol := inst.statement, inst.witness, inst.protocol
	publicKey := statement.PublicKey()
	require.NoError(t, protocol.ValidateStatement(statement, witness))

	_, err := paillierecdsa.NewStatement(nil, statement.ScaledKeyCiphertext(), statement.Ciphertext(), statement.SharePoint(), statement.Message(), statement.R(), statement.NoncePoint())
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
	_, err = paillierecdsa.NewStatement(publicKey, statement.ScaledKeyCiphertext(), statement.Ciphertext(), statement.SharePoint(), statement.Message(), statement.R(), curve.OpIdentity())
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument, "identity nonce point")
	_, err = paillierecdsa.NewWitness[*k256.Scalar](nil, nil, nil, nil)
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
	require.ErrorIs(t, protocol.ValidateStatement(nil, witness), paillierecdsa.ErrInvalidArgument)
	require.ErrorIs(t, protocol.ValidateStatement(statement, nil), paillierecdsa.ErrInvalidArgument)

	t.Run("mask out of range", func(t *testing.T) {
		t.Parallel()
		bad, err := paillierecdsa.NewWitness(witness.InverseNonce(), witness.ShareTerm(), protocol.MaskBound().Abs(), witness.Nonce())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.ValidateStatement(statement, bad), paillierecdsa.ErrValidationFailed)
	})
	t.Run("wrong inverse nonce", func(t *testing.T) {
		t.Parallel()
		bad, err := paillierecdsa.NewWitness(witness.InverseNonce().Add(curve.ScalarField().One()), witness.ShareTerm(), witness.Mask(), witness.Nonce())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.ValidateStatement(statement, bad), paillierecdsa.ErrValidationFailed)
	})
	t.Run("wrong share term", func(t *testing.T) {
		t.Parallel()
		bad, err := paillierecdsa.NewWitness(witness.InverseNonce(), witness.ShareTerm().Add(curve.ScalarField().One()), witness.Mask(), witness.Nonce())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.ValidateStatement(statement, bad), paillierecdsa.ErrValidationFailed)
	})
	t.Run("wrong ciphertext", func(t *testing.T) {
		t.Parallel()
		one, err := paillier.NewPlaintext(publicKey.PlaintextGroup().One())
		require.NoError(t, err)
		shifted, err := publicKey.Shift(statement.Ciphertext(), one)
		require.NoError(t, err)
		bad, err := paillierecdsa.NewStatement(publicKey, statement.ScaledKeyCiphertext(), shifted, statement.SharePoint(), statement.Message(), statement.R(), statement.NoncePoint())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.ValidateStatement(bad, witness), paillierecdsa.ErrValidationFailed)
	})
	t.Run("modulus too small", func(t *testing.T) {
		t.Parallel()
		small := newInstance(t, curve, curve.ScalarField(), 1024, pcg.NewRandomised())
		require.ErrorIs(t, protocol.ValidatePublicKey(small.statement.PublicKey()), paillierecdsa.ErrValidationFailed, "1024 bits are below q³·2^291")
		require.ErrorIs(t, protocol.ValidateStatement(small.statement, small.witness), paillierecdsa.ErrValidationFailed)
		_, _, err := protocol.RunSimulator(small.statement, randomChallenge(t, prng))
		require.ErrorIs(t, err, paillierecdsa.ErrValidationFailed)
	})
}

func TestVerifyRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, field, paillierKeyLen, prng)
	statement, protocol := inst.statement, inst.protocol
	publicKey := statement.PublicKey()
	key, err := commitmentKey()
	require.NoError(t, err)

	commitment, state, err := protocol.ComputeProverCommitment(statement, inst.witness)
	require.NoError(t, err)
	challenge := randomChallenge(t, prng)
	response, err := protocol.ComputeProverResponse(statement, inst.witness, commitment, state, challenge)
	require.NoError(t, err)
	require.NoError(t, protocol.Verify(statement, commitment, challenge, response))

	one, err := paillier.NewPlaintext(publicKey.PlaintextGroup().One())
	require.NoError(t, err)
	oneMessage, err := intcom.NewMessage(num.Z().One())
	require.NoError(t, err)
	shiftCommitment := func(t *testing.T, c *intcom.Commitment) *intcom.Commitment {
		t.Helper()
		shifted, err := key.Shift(c, oneMessage)
		require.NoError(t, err)
		return shifted
	}
	withStatement := func(t *testing.T, ciphertext *paillier.Ciphertext, sharePoint *k256.Point, message, r *k256.Scalar) *k256Statement {
		t.Helper()
		out, err := paillierecdsa.NewStatement(publicKey, statement.ScaledKeyCiphertext(), ciphertext, sharePoint, message, r, statement.NoncePoint())
		require.NoError(t, err)
		return out
	}
	withResponse := func(t *testing.T, index int, value *num.Int) *paillierecdsa.Response {
		t.Helper()
		values := append([]*num.Int(nil), response.Values()...)
		values[index] = value
		out, err := paillierecdsa.NewResponse(values, response.Blindings(), response.Nonce())
		require.NoError(t, err)
		return out
	}

	t.Run("different challenge", func(t *testing.T) {
		t.Parallel()
		other := randomChallenge(t, pcg.NewRandomised())
		require.NotEqual(t, challenge, other)
		require.ErrorIs(t, protocol.Verify(statement, commitment, other, response), paillierecdsa.ErrVerificationFailed)
		require.ErrorIs(t, protocol.Verify(statement, commitment, challenge[:4], response), paillierecdsa.ErrInvalidArgument)
		require.ErrorIs(t, protocol.Verify(nil, commitment, challenge, response), paillierecdsa.ErrInvalidArgument)
	})
	for index := range 3 {
		t.Run("modified response value", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, withResponse(t, index, response.Values()[index].Add(num.Z().One()))), paillierecdsa.ErrVerificationFailed)
		})
		t.Run("negative response value", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, withResponse(t, index, response.Values()[index].Neg())), paillierecdsa.ErrVerificationFailed)
		})
		t.Run("modified response blinding", func(t *testing.T) {
			t.Parallel()
			blindings := append([]*intcom.Witness(nil), response.Blindings()...)
			shifted, err := intcom.NewWitness(blindings[index].Value().Add(num.Z().One()))
			require.NoError(t, err)
			blindings[index] = shifted
			tampered, err := paillierecdsa.NewResponse(response.Values(), blindings, response.Nonce())
			require.NoError(t, err)
			require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, tampered), paillierecdsa.ErrVerificationFailed)
		})
		t.Run("modified witness commitment", func(t *testing.T) {
			t.Parallel()
			witnessCommitments := append([]*intcom.Commitment(nil), commitment.WitnessCommitments()...)
			witnessCommitments[index] = shiftCommitment(t, witnessCommitments[index])
			tampered, err := paillierecdsa.NewCommitment(witnessCommitments, commitment.MaskCommitments(), commitment.GeneratorMask(), commitment.ShareMask(), commitment.CiphertextMask())
			require.NoError(t, err)
			require.ErrorIs(t, protocol.Verify(statement, tampered, challenge, response), paillierecdsa.ErrVerificationFailed)
		})
	}
	for index := range 3 {
		withBlinding := func(t *testing.T, value *num.Int) *paillierecdsa.Response {
			t.Helper()
			blindings := append([]*intcom.Witness(nil), response.Blindings()...)
			blinding, err := intcom.NewWitness(value)
			require.NoError(t, err)
			blindings[index] = blinding
			out, err := paillierecdsa.NewResponse(response.Values(), blindings, response.Nonce())
			require.NoError(t, err)
			return out
		}
		t.Run("honest blinding is below the bound", func(t *testing.T) {
			t.Parallel()
			require.True(t, response.Blindings()[index].Value().Compare(protocol.BlindingBound()).IsLessThan())
		})
		t.Run("blinding at the bound", func(t *testing.T) {
			t.Parallel()
			err := protocol.Verify(statement, commitment, challenge, withBlinding(t, protocol.BlindingBound()))
			require.ErrorIs(t, err, paillierecdsa.ErrVerificationFailed)
			require.ErrorContains(t, err, "blinding")
		})
		t.Run("huge blinding", func(t *testing.T) {
			t.Parallel()
			err := protocol.Verify(statement, commitment, challenge, withBlinding(t, protocol.BlindingBound().Lsh(100000)))
			require.ErrorIs(t, err, paillierecdsa.ErrVerificationFailed)
			require.ErrorContains(t, err, "blinding")
		})
		t.Run("negative blinding", func(t *testing.T) {
			t.Parallel()
			err := protocol.Verify(statement, commitment, challenge, withBlinding(t, response.Blindings()[index].Value().Neg()))
			require.ErrorIs(t, err, paillierecdsa.ErrVerificationFailed)
			require.ErrorContains(t, err, "blinding")
		})
	}
	t.Run("response above the bound", func(t *testing.T) {
		t.Parallel()
		// Large enough to exceed q·2^(κs+κc+1) yet keep the curve equation
		// satisfied modulo q: add q·2^(κs+κc+1).
		order, err := num.Z().FromCardinal(field.Order())
		require.NoError(t, err)
		above := response.Values()[0].Add(order.Lsh(base.StatisticalSecurityBits + base.ComputationalSecurityBits + 1))
		require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, withResponse(t, 0, above)), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("modified response nonce", func(t *testing.T) {
		t.Parallel()
		other, err := publicKey.SampleNonce(pcg.NewRandomised())
		require.NoError(t, err)
		nonce, err := publicKey.NonceOp(response.Nonce(), other)
		require.NoError(t, err)
		tampered, err := paillierecdsa.NewResponse(response.Values(), response.Blindings(), nonce)
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, tampered), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("modified generator mask", func(t *testing.T) {
		t.Parallel()
		tampered, err := paillierecdsa.NewCommitment(commitment.WitnessCommitments(), commitment.MaskCommitments(), commitment.GeneratorMask().Op(curve.Generator()), commitment.ShareMask(), commitment.CiphertextMask())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(statement, tampered, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("modified share mask", func(t *testing.T) {
		t.Parallel()
		tampered, err := paillierecdsa.NewCommitment(commitment.WitnessCommitments(), commitment.MaskCommitments(), commitment.GeneratorMask(), commitment.ShareMask().Op(curve.Generator()), commitment.CiphertextMask())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(statement, tampered, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("modified mask ciphertext", func(t *testing.T) {
		t.Parallel()
		shifted, err := publicKey.Shift(commitment.CiphertextMask(), one)
		require.NoError(t, err)
		tampered, err := paillierecdsa.NewCommitment(commitment.WitnessCommitments(), commitment.MaskCommitments(), commitment.GeneratorMask(), commitment.ShareMask(), shifted)
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(statement, tampered, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("different partial signature", func(t *testing.T) {
		t.Parallel()
		shifted, err := publicKey.Shift(statement.Ciphertext(), one)
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(withStatement(t, shifted, statement.SharePoint(), statement.Message(), statement.R()), commitment, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("different share point", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, protocol.Verify(withStatement(t, statement.Ciphertext(), statement.SharePoint().Op(curve.Generator()), statement.Message(), statement.R()), commitment, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("different message", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, protocol.Verify(withStatement(t, statement.Ciphertext(), statement.SharePoint(), statement.Message().Add(field.One()), statement.R()), commitment, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
	t.Run("different r", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, protocol.Verify(withStatement(t, statement.Ciphertext(), statement.SharePoint(), statement.Message(), statement.R().Add(field.One())), commitment, challenge, response), paillierecdsa.ErrVerificationFailed)
	})
}

func TestSimulator(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)

	challenge := randomChallenge(t, prng)
	commitment, response, err := inst.protocol.RunSimulator(inst.statement, challenge)
	require.NoError(t, err)
	require.NoError(t, inst.protocol.Verify(inst.statement, commitment, challenge, response))

	// An honest response is e·w_i + w'_i with w'_i uniform in the mask range,
	// so a simulated response must stay below the mask range too, not merely
	// below the verifier's doubled bound.
	order, err := num.Z().FromCardinal(curve.Order())
	require.NoError(t, err)
	const slack = base.StatisticalSecurityBits + base.ComputationalSecurityBits
	maskRanges := []*num.Int{order.Lsh(slack), order.Lsh(slack), inst.protocol.MaskBound().Lsh(slack)}
	for range 8 {
		_, response, err := inst.protocol.RunSimulator(inst.statement, randomChallenge(t, prng))
		require.NoError(t, err)
		for i, value := range response.Values() {
			require.False(t, value.IsNegative())
			require.True(t, value.Compare(maskRanges[i]).IsLessThan(), "simulated response %d outside the mask range", i)
		}
	}

	_, _, err = inst.protocol.RunSimulator(inst.statement, challenge[:4])
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
	_, _, err = inst.protocol.RunSimulator(nil, challenge)
	require.ErrorIs(t, err, paillierecdsa.ErrInvalidArgument)
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	inst := newInstance(t, curve, curve.ScalarField(), paillierKeyLen, prng)
	commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
	require.NoError(t, err)
	challenge := randomChallenge(t, prng)
	response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
	require.NoError(t, err)

	statementData, err := serde.MarshalCBOR(inst.statement)
	require.NoError(t, err)
	statement, err := serde.UnmarshalCBOR[*k256Statement](statementData)
	require.NoError(t, err)
	require.Equal(t, inst.statement.Bytes(), statement.Bytes())

	commitmentData, err := serde.MarshalCBOR(commitment)
	require.NoError(t, err)
	decodedCommitment, err := serde.UnmarshalCBOR[*k256Commitment](commitmentData)
	require.NoError(t, err)
	require.Equal(t, commitment.Bytes(), decodedCommitment.Bytes())

	responseData, err := serde.MarshalCBOR(response)
	require.NoError(t, err)
	decodedResponse, err := serde.UnmarshalCBOR[*paillierecdsa.Response](responseData)
	require.NoError(t, err)
	require.Equal(t, response.Bytes(), decodedResponse.Bytes())

	require.NoError(t, inst.protocol.Verify(statement, decodedCommitment, sigma.ChallengeBytes(challenge), decodedResponse))
}
