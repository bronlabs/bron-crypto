package pailliern_test

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/paillier/pailliern"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

const (
	smallKeyLen = 512
	wideKeyLen  = 1024
)

func sampleKey(tb testing.TB, keyLen uint, prng io.Reader) *paillier.SecretKey {
	tb.Helper()
	secretKey, err := paillier.SampleSecretKey(keyLen, prng)
	require.NoError(tb, err)
	return secretKey
}

func sessionTape() transcripts.Transcript {
	tape := hagrid.NewTranscript("pailliern-session")
	tape.AppendBytes("context", []byte("outer protocol context"))
	return tape
}

func TestInteractiveHappyPath(t *testing.T) {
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
	require.NoError(t, verifier.Verify(proof))
}

func TestNonInteractiveHappyPath(t *testing.T) {
	t.Parallel()
	for name, keyLen := range map[string]uint{"512": smallKeyLen, "1024": wideKeyLen} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()
			secretKey := sampleKey(t, keyLen, prng)

			prover, err := pailliern.NewProver(secretKey)
			require.NoError(t, err)
			proverTape := sessionTape()
			proof, err := prover.ProveNonInteractively(proverTape)
			require.NoError(t, err)

			verifier, err := pailliern.NewVerifier(secretKey.Public(), prng)
			require.NoError(t, err)
			verifierTape := sessionTape()
			require.NoError(t, verifier.VerifyNonInteractively(verifierTape, proof))

			// Both parties leave the transcript in the same state.
			proverBytes, err := proverTape.ExtractBytes("after", 16)
			require.NoError(t, err)
			verifierBytes, err := verifierTape.ExtractBytes("after", 16)
			require.NoError(t, err)
			require.Equal(t, proverBytes, verifierBytes)
		})
	}
}
