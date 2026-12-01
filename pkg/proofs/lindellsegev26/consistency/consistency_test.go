package consistency_test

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
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/consistency"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

type (
	k256Statement  = consistency.Statement[*k256.Point, *k256.Scalar]
	k256Commitment = consistency.Commitment[*k256.Point, *k256.Scalar]
	k256Response   = consistency.Response[*k256.Scalar]
)

func TestProtocolParameters(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	key, err := pedersencom.ExtractCommitmentKey(hagrid.NewTranscript("consistency-key"), "test", curve.Generator())
	require.NoError(t, err)

	protocol, err := consistency.NewProtocol(key, 128, 2, prng)
	require.NoError(t, err)
	require.Equal(t, 16, consistency.ChallengeBits)
	require.Equal(t, 8, consistency.Repetitions, "⌈κc / ℓ⌉ with κc = 128")
	require.Equal(t, 16, consistency.ChallengeBytesLength)
	require.Equal(t, 128+16+80+4, consistency.MaskBits(128, 2), "τ + ℓ + κs + ⌈log2(t·m)⌉")
	require.Equal(t, 128+consistency.MaskBits(128, 2)+2, consistency.MinModulusBits(128, 2))
	require.Equal(t, 128, protocol.DigitBits())
	require.Equal(t, 2, protocol.Count())
	require.Equal(t, 256, protocol.Length())
	require.Equal(t, consistency.MaskBits(128, 2), protocol.MaskBits())
	require.Equal(t, consistency.MinModulusBits(128, 2), protocol.MinModulusBits())
	require.Equal(t, uint(2), protocol.SpecialSoundness())
	require.Equal(t, uint(128), protocol.SoundnessError())
	require.Equal(t, 16, protocol.GetChallengeBytesLength())
	require.Contains(t, string(protocol.Name()), consistency.Name)
	require.True(t, protocol.Key().Equal(key))

	_, err = consistency.NewProtocol[*k256.Point, *k256.Scalar](nil, 4, 2, prng)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewProtocol(key, 0, 2, prng)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewProtocol(key, 4, 0, prng)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewProtocol(key, 4, 2, nil)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewProtocol(key, 256, 1, prng)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument, "digit width must be below the field bit length")
}

func TestStatementAndWitnessValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, 4, 2, testKeyLen, prng)
	digits := inst.statement.Digits()

	_, err := consistency.NewStatement(nil, inst.statement.Ciphertext(), digits)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewStatement(inst.publicKey, nil, digits)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewStatement[*k256.Point, *k256.Scalar](inst.publicKey, inst.statement.Ciphertext(), nil)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	_, err = consistency.NewWitness[*k256.Scalar](nil, nil, nil)
	require.ErrorIs(t, err, consistency.ErrInvalidArgument)
	require.ErrorIs(t, inst.protocol.ValidateStatement(nil, inst.witness), consistency.ErrInvalidArgument)
	require.NoError(t, inst.protocol.ValidateStatement(inst.statement, inst.witness))

	t.Run("wrong digit count", func(t *testing.T) {
		t.Parallel()
		statement, err := consistency.NewStatement(inst.publicKey, inst.statement.Ciphertext(), digits[:1])
		require.NoError(t, err)
		require.ErrorIs(t, inst.protocol.ValidateStatement(statement, inst.witness), consistency.ErrValidationFailed)
	})
	t.Run("value out of range", func(t *testing.T) {
		t.Parallel()
		tooLarge := num.N().One().Lsh(uint(inst.protocol.Length()))
		_, err := inst.protocol.Digits(tooLarge)
		require.ErrorIs(t, err, consistency.ErrValidationFailed, "2^(τ·m) is out of range")
		nonce, err := inst.publicKey.SampleNonce(prng)
		require.NoError(t, err)
		witness, err := consistency.NewWitness(tooLarge, nonce, []*k256.Scalar{field.One(), field.One()})
		require.NoError(t, err)
		require.ErrorIs(t, inst.protocol.ValidateStatement(inst.statement, witness), consistency.ErrValidationFailed)
	})
	t.Run("witness does not open the ciphertext", func(t *testing.T) {
		t.Parallel()
		other := newInstanceWithValue(t, inst.protocol, inst.publicKey, num.N().One(), prng)
		require.ErrorIs(t, inst.protocol.ValidateStatement(inst.statement, other.witness), consistency.ErrValidationFailed)
	})
	t.Run("witness does not open the digit commitments", func(t *testing.T) {
		t.Parallel()
		other := newInstanceWithValue(t, inst.protocol, inst.publicKey, num.N().One(), prng)
		mixed, err := consistency.NewStatement(inst.publicKey, other.statement.Ciphertext(), digits)
		require.NoError(t, err)
		require.ErrorIs(t, inst.protocol.ValidateStatement(mixed, other.witness), consistency.ErrValidationFailed)
	})
	t.Run("modulus too small", func(t *testing.T) {
		t.Parallel()
		wide, err := consistency.NewProtocol(inst.protocol.Key(), 128, 2, prng)
		require.NoError(t, err)
		secretKey, err := paillier.SampleSecretKey(256, prng)
		require.NoError(t, err)
		require.Less(t, 256, wide.MinModulusBits())
		require.ErrorIs(t, wide.ValidatePublicKey(secretKey.Public()), consistency.ErrValidationFailed)
		small := newInstanceWithValue(t, wide, secretKey.Public(), num.N().One(), prng)
		require.ErrorIs(t, wide.ValidateStatement(small.statement, small.witness), consistency.ErrValidationFailed)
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
		require.ErrorIs(t, inst.protocol.ValidatePublicKey(publicKey), consistency.ErrValidationFailed)

		smallFactor := newInstanceWithValue(t, inst.protocol, publicKey, num.N().One(), prng)
		require.ErrorIs(t, inst.protocol.ValidateStatement(smallFactor.statement, smallFactor.witness), consistency.ErrValidationFailed)
		challenge := randomChallenge(t, prng)
		commitment, response, err := inst.protocol.RunSimulator(smallFactor.statement, challenge)
		require.NoError(t, err)
		require.ErrorIs(t, inst.protocol.Verify(smallFactor.statement, commitment, challenge, response), consistency.ErrValidationFailed, "the verifier must reject the modulus itself")
	})
}

func TestVerifyRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	field := curve.ScalarField()
	inst := newInstance(t, curve, 4, 2, testKeyLen, prng)
	protocol := inst.protocol
	publicKey := inst.publicKey

	commitment, state, err := protocol.ComputeProverCommitment(inst.statement, inst.witness)
	require.NoError(t, err)
	challenge := randomChallenge(t, prng)
	response, err := protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
	require.NoError(t, err)
	require.NoError(t, protocol.Verify(inst.statement, commitment, challenge, response))

	one, err := paillier.NewPlaintext(publicKey.PlaintextGroup().One())
	require.NoError(t, err)
	shift := func(t *testing.T, c *pedersencom.Commitment[*k256.Point, *k256.Scalar]) *pedersencom.Commitment[*k256.Point, *k256.Scalar] {
		t.Helper()
		out, err := pedersencom.NewCommitment[*k256.Point, *k256.Scalar](c.Value().Op(curve.Generator()))
		require.NoError(t, err)
		return out
	}

	t.Run("different challenge", func(t *testing.T) {
		t.Parallel()
		other := randomChallenge(t, prng)
		require.NotEqual(t, challenge, other)
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, other, response), consistency.ErrVerificationFailed)
	})
	t.Run("wrong challenge length", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, challenge[:4], response), consistency.ErrInvalidArgument)
	})
	t.Run("nil inputs", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, protocol.Verify(nil, commitment, challenge, response), consistency.ErrInvalidArgument)
		require.ErrorIs(t, protocol.Verify(inst.statement, nil, challenge, response), consistency.ErrInvalidArgument)
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, challenge, nil), consistency.ErrInvalidArgument)
	})
	t.Run("different ciphertext", func(t *testing.T) {
		t.Parallel()
		shifted, err := publicKey.Shift(inst.statement.Ciphertext(), one)
		require.NoError(t, err)
		statement, err := consistency.NewStatement(publicKey, shifted, inst.statement.Digits())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, response), consistency.ErrVerificationFailed)
	})
	t.Run("different digit commitment", func(t *testing.T) {
		t.Parallel()
		digits := inst.statement.Digits()
		digits[1] = shift(t, digits[1])
		statement, err := consistency.NewStatement(publicKey, inst.statement.Ciphertext(), digits)
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(statement, commitment, challenge, response), consistency.ErrVerificationFailed)
	})
	t.Run("modified mask commitment", func(t *testing.T) {
		t.Parallel()
		masks := commitment.Masks()
		masks[2][0] = shift(t, masks[2][0])
		tampered, err := consistency.NewCommitment(commitment.Ciphertexts(), masks)
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(inst.statement, tampered, challenge, response), consistency.ErrVerificationFailed)
	})
	t.Run("modified mask ciphertext", func(t *testing.T) {
		t.Parallel()
		ciphertexts := commitment.Ciphertexts()
		var err error
		ciphertexts[3], err = publicKey.Shift(ciphertexts[3], one)
		require.NoError(t, err)
		tampered, err := consistency.NewCommitment(ciphertexts, commitment.Masks())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(inst.statement, tampered, challenge, response), consistency.ErrVerificationFailed)
	})
	t.Run("modified response integer", func(t *testing.T) {
		t.Parallel()
		integers := response.Integers()
		integers[0][0] = integers[0][0].Increment()
		tampered, err := consistency.NewResponse(integers, response.Scalars(), response.Nonces())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, challenge, tampered), consistency.ErrVerificationFailed)
	})
	t.Run("response integer above the bound", func(t *testing.T) {
		t.Parallel()
		integers := response.Integers()
		integers[0][1] = num.N().One().Lsh(uint(protocol.MaskBits())).Increment()
		tampered, err := consistency.NewResponse(integers, response.Scalars(), response.Nonces())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, challenge, tampered), consistency.ErrVerificationFailed)
	})
	t.Run("modified response scalar", func(t *testing.T) {
		t.Parallel()
		scalars := response.Scalars()
		scalars[consistency.Repetitions-1][1] = scalars[consistency.Repetitions-1][1].Add(field.One())
		tampered, err := consistency.NewResponse(response.Integers(), scalars, response.Nonces())
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, challenge, tampered), consistency.ErrVerificationFailed, "the batched Pedersen check must catch a single wrong equation")
	})
	t.Run("modified response nonce", func(t *testing.T) {
		t.Parallel()
		nonces := response.Nonces()
		var err error
		nonces[0], err = publicKey.NonceOp(nonces[0], nonces[1])
		require.NoError(t, err)
		tampered, err := consistency.NewResponse(response.Integers(), response.Scalars(), nonces)
		require.NoError(t, err)
		require.ErrorIs(t, protocol.Verify(inst.statement, commitment, challenge, tampered), consistency.ErrVerificationFailed)
	})
}

func TestSimulator(t *testing.T) {
	t.Parallel()
	for _, shape := range [][2]int{{4, 2}, {128, 2}} {
		t.Run(shapeName(shape), func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			inst := newInstance(t, k256.NewCurve(), shape[0], shape[1], testKeyLen, prng)
			challenge := randomChallenge(t, prng)
			commitment, response, err := inst.protocol.RunSimulator(inst.statement, challenge)
			require.NoError(t, err)
			require.NoError(t, inst.protocol.Verify(inst.statement, commitment, challenge, response))

			_, _, err = inst.protocol.RunSimulator(inst.statement, challenge[:4])
			require.ErrorIs(t, err, consistency.ErrInvalidArgument)
			_, _, err = inst.protocol.RunSimulator(nil, challenge)
			require.ErrorIs(t, err, consistency.ErrInvalidArgument)
		})
	}
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	inst := newInstance(t, k256.NewCurve(), 8, 4, testKeyLen, prng)

	commitment, state, err := inst.protocol.ComputeProverCommitment(inst.statement, inst.witness)
	require.NoError(t, err)
	challenge := randomChallenge(t, prng)
	response, err := inst.protocol.ComputeProverResponse(inst.statement, inst.witness, commitment, state, challenge)
	require.NoError(t, err)

	statementData, err := serde.MarshalCBOR(inst.statement)
	require.NoError(t, err)
	decodedStatement, err := serde.UnmarshalCBOR[*k256Statement](statementData)
	require.NoError(t, err)
	require.Equal(t, inst.statement.Bytes(), decodedStatement.Bytes())

	commitmentData, err := serde.MarshalCBOR(commitment)
	require.NoError(t, err)
	decodedCommitment, err := serde.UnmarshalCBOR[*k256Commitment](commitmentData)
	require.NoError(t, err)
	require.Equal(t, commitment.Bytes(), decodedCommitment.Bytes())

	responseData, err := serde.MarshalCBOR(response)
	require.NoError(t, err)
	decodedResponse, err := serde.UnmarshalCBOR[*k256Response](responseData)
	require.NoError(t, err)
	require.Equal(t, response.Bytes(), decodedResponse.Bytes())

	require.NoError(t, inst.protocol.Verify(decodedStatement, decodedCommitment, challenge, decodedResponse))
}
