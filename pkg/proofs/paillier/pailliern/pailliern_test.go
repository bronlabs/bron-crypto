package pailliern_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/nt"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/znstar"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/paillier/pailliern"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

func TestParameters(t *testing.T) {
	t.Parallel()
	require.Equal(t, 1<<16, pailliern.Alpha)
	require.Equal(t, 8, pailliern.Repetitions)
	require.GreaterOrEqual(t, pailliern.Repetitions*pailliern.AlphaBits, base.ComputationalSecurityBits, "soundness error α^(−m) must be at most 2^(−κc)")
}

// smallFactorKey returns a public key whose modulus is 65521·p, with 65521
// the largest prime below 2^16.
func smallFactorKey(t *testing.T, prng *pcg.Pcg) *paillier.PublicKey {
	t.Helper()
	p, _, err := nt.GeneratePrimePair(num.NPlus(), 1024, prng)
	require.NoError(t, err)
	small, err := num.NPlus().FromBytesBE([]byte{0xff, 0xf1})
	require.NoError(t, err)
	n := small.Mul(p)
	group, err := znstar.NewPaillierGroupOfUnknownOrder(n.Square(), n)
	require.NoError(t, err)
	publicKey, err := paillier.NewPublicKey(group)
	require.NoError(t, err)
	return publicKey
}

func TestValidation(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	secretKey := sampleKey(t, smallKeyLen, prng)
	publicKey := secretKey.Public()

	_, err := pailliern.NewProver(nil)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument)
	_, err = pailliern.NewVerifier(nil, prng)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument)
	_, err = pailliern.NewVerifier(publicKey, nil)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument)
	require.ErrorIs(t, pailliern.ValidatePublicKey(nil), pailliern.ErrInvalidArgument)
	require.NoError(t, pailliern.ValidatePublicKey(publicKey))

	values := make([]*num.Nat, pailliern.Repetitions)
	for i := range values {
		values[i] = num.N().One()
	}
	_, err = pailliern.NewChallenge(values[:1])
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument, "wrong count")
	_, err = pailliern.NewProof(values[:1])
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument, "wrong count")
	values[0] = nil
	_, err = pailliern.NewChallenge(values)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument, "nil value")
	_, err = pailliern.NewProof(values)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument, "nil root")

	t.Run("modulus with a small prime factor", func(t *testing.T) {
		t.Parallel()
		bad := smallFactorKey(t, pcg.NewRandomised())
		require.ErrorIs(t, pailliern.ValidatePublicKey(bad), pailliern.ErrValidationFailed)
		_, err := pailliern.NewVerifier(bad, prng)
		require.ErrorIs(t, err, pailliern.ErrValidationFailed)
	})
	t.Run("challenge value that is not a unit", func(t *testing.T) {
		t.Parallel()
		prover, err := pailliern.NewProver(secretKey)
		require.NoError(t, err)
		for name, value := range map[string]*num.Nat{"zero": num.N().Zero(), "N": publicKey.Group().N().Nat()} {
			bad := make([]*num.Nat, pailliern.Repetitions)
			for i := range bad {
				bad[i] = num.N().One()
			}
			bad[2] = value
			challenge, err := pailliern.NewChallenge(bad)
			require.NoError(t, err)
			_, err = prover.Round1(challenge)
			require.ErrorIs(t, err, pailliern.ErrValidationFailed, name)
		}
	})
}

func TestRoundOrder(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	secretKey := sampleKey(t, smallKeyLen, prng)

	prover, err := pailliern.NewProver(secretKey)
	require.NoError(t, err)
	verifier, err := pailliern.NewVerifier(secretKey.Public(), prng)
	require.NoError(t, err)
	require.ErrorIs(t, verifier.Verify(nil), pailliern.ErrRound, "Verify before Round1")
	_, err = prover.Round1(nil)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument, "nil challenge")

	challenge, err := verifier.Round1()
	require.NoError(t, err)
	_, err = verifier.Round1()
	require.ErrorIs(t, err, pailliern.ErrRound, "Round1 twice")
	require.ErrorIs(t, verifier.Verify(nil), pailliern.ErrInvalidArgument, "nil proof")
	proof, err := prover.Round1(challenge)
	require.NoError(t, err)
	_, err = prover.Round1(challenge)
	require.ErrorIs(t, err, pailliern.ErrRound, "Round1 twice")
	_, err = prover.ProveNonInteractively(sessionTape())
	require.ErrorIs(t, err, pailliern.ErrRound, "non-interactive proving on a used prover")
	require.ErrorIs(t, verifier.VerifyNonInteractively(sessionTape(), proof), pailliern.ErrRound, "non-interactive verification on a used verifier")
	require.NoError(t, verifier.Verify(proof))

	fresh, err := pailliern.NewVerifier(secretKey.Public(), prng)
	require.NoError(t, err)
	require.ErrorIs(t, fresh.VerifyNonInteractively(nil, proof), pailliern.ErrInvalidArgument)
	require.ErrorIs(t, fresh.VerifyNonInteractively(sessionTape(), nil), pailliern.ErrInvalidArgument)
	_, err = prover.ProveNonInteractively(nil)
	require.ErrorIs(t, err, pailliern.ErrInvalidArgument)
}

// withRoot returns a copy of proof with root i replaced.
func withRoot(t *testing.T, proof *pailliern.Proof, i int, root *num.Nat) *pailliern.Proof {
	t.Helper()
	roots := make([]*num.Nat, len(proof.Roots()))
	copy(roots, proof.Roots())
	roots[i] = root
	tampered, err := pailliern.NewProof(roots)
	require.NoError(t, err)
	return tampered
}

func TestInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	secretKey := sampleKey(t, smallKeyLen, prng)

	prover, err := pailliern.NewProver(secretKey)
	require.NoError(t, err)
	verifier, err := pailliern.NewVerifier(secretKey.Public(), prng)
	require.NoError(t, err)
	challenge, err := verifier.Round1()
	require.NoError(t, err)
	proof, err := prover.Round1(challenge)
	require.NoError(t, err)

	require.ErrorIs(t, verifier.Verify(withRoot(t, proof, 0, proof.Roots()[0].Increment())), pailliern.ErrVerificationFailed, "modified root")
	require.ErrorIs(t, verifier.Verify(withRoot(t, proof, 1, num.N().Zero())), pailliern.ErrVerificationFailed, "zero root")
	require.ErrorIs(t, verifier.Verify(withRoot(t, proof, 2, secretKey.Group().N().Nat())), pailliern.ErrVerificationFailed, "root equal to N")

	// A proof for another verifier's challenge.
	other, err := pailliern.NewVerifier(secretKey.Public(), prng)
	require.NoError(t, err)
	otherChallenge, err := other.Round1()
	require.NoError(t, err)
	otherProver, err := pailliern.NewProver(secretKey)
	require.NoError(t, err)
	otherProof, err := otherProver.Round1(otherChallenge)
	require.NoError(t, err)
	require.ErrorIs(t, verifier.Verify(otherProof), pailliern.ErrVerificationFailed, "proof for a different challenge")

	require.NoError(t, verifier.Verify(proof))
}

func TestNonInteractiveRejectsTampering(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	secretKey := sampleKey(t, smallKeyLen, prng)
	publicKey := secretKey.Public()

	prover, err := pailliern.NewProver(secretKey)
	require.NoError(t, err)
	proof, err := prover.ProveNonInteractively(sessionTape())
	require.NoError(t, err)

	verify := func(t *testing.T, publicKey *paillier.PublicKey, proof *pailliern.Proof) error {
		t.Helper()
		verifier, err := pailliern.NewVerifier(publicKey, pcg.NewRandomised())
		require.NoError(t, err)
		return verifier.VerifyNonInteractively(sessionTape(), proof)
	}
	require.NoError(t, verify(t, publicKey, proof))

	t.Run("different transcript context", func(t *testing.T) {
		t.Parallel()
		verifier, err := pailliern.NewVerifier(publicKey, pcg.NewRandomised())
		require.NoError(t, err)
		require.ErrorIs(t, verifier.VerifyNonInteractively(hagrid.NewTranscript("pailliern-session"), proof), pailliern.ErrVerificationFailed)
	})
	t.Run("modified root", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, verify(t, publicKey, withRoot(t, proof, 0, proof.Roots()[0].Increment())), pailliern.ErrVerificationFailed)
	})
	t.Run("swapped roots", func(t *testing.T) {
		t.Parallel()
		roots := make([]*num.Nat, len(proof.Roots()))
		copy(roots, proof.Roots())
		roots[0], roots[1] = roots[1], roots[0]
		swapped, err := pailliern.NewProof(roots)
		require.NoError(t, err)
		require.ErrorIs(t, verify(t, publicKey, swapped), pailliern.ErrVerificationFailed)
	})
	t.Run("different key", func(t *testing.T) {
		t.Parallel()
		otherKey := sampleKey(t, smallKeyLen, pcg.NewRandomised())
		require.ErrorIs(t, verify(t, otherKey.Public(), proof), pailliern.ErrVerificationFailed)
	})
}

func TestCBORRoundTrip(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	secretKey := sampleKey(t, smallKeyLen, prng)

	prover, err := pailliern.NewProver(secretKey)
	require.NoError(t, err)
	verifier, err := pailliern.NewVerifier(secretKey.Public(), prng)
	require.NoError(t, err)
	challenge, err := verifier.Round1()
	require.NoError(t, err)

	challengeData, err := serde.MarshalCBOR(challenge)
	require.NoError(t, err)
	decodedChallenge, err := serde.UnmarshalCBOR[*pailliern.Challenge](challengeData)
	require.NoError(t, err)
	for i, value := range challenge.Values() {
		require.True(t, value.Equal(decodedChallenge.Values()[i]))
	}
	proof, err := prover.Round1(decodedChallenge)
	require.NoError(t, err)

	proofData, err := serde.MarshalCBOR(proof)
	require.NoError(t, err)
	decodedProof, err := serde.UnmarshalCBOR[*pailliern.Proof](proofData)
	require.NoError(t, err)
	require.Equal(t, proof.Bytes(), decodedProof.Bytes())
	require.NoError(t, verifier.Verify(decodedProof))

	_, err = serde.UnmarshalCBOR[*pailliern.Proof](challengeData[:3])
	require.Error(t, err)
}
