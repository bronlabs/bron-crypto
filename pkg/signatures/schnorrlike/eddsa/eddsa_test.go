package eddsa_test

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike/eddsa"

	_ "embed"
)

type rfc8032TestVectors struct {
	Vectors []rfc8032TestVector `json:"vectors"`
}

type rfc8032TestVector struct {
	Name      string `json:"name"`
	SecretKey string `json:"secretKey"`
	PublicKey string `json:"publicKey"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
}

//go:embed testvectors/rfc8032_ed25519.json
var ed25519TestVectorsJson string

//go:embed testvectors/rfc8032_ed448.json
var ed448TestVectorsJson string

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func loadVectors(t *testing.T, data string) []rfc8032TestVector {
	t.Helper()
	var vectors rfc8032TestVectors
	require.NoError(t, json.Unmarshal([]byte(data), &vectors))
	return vectors.Vectors
}

// RFC 8032, Section 7.1: pure Ed25519 vectors.
func Test_RFC8032Ed25519Vectors(t *testing.T) {
	t.Parallel()

	vectors := loadVectors(t, ed25519TestVectorsJson)
	require.Len(t, vectors, 5)
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			require.Empty(t, vector.Context)
			runRFC8032Vector(t, eddsa.Ed25519(), vector)
		})
	}
}

// RFC 8032, Section 7.4: pure Ed448 vectors, one of them with a context.
func Test_RFC8032Ed448Vectors(t *testing.T) {
	t.Parallel()

	vectors := loadVectors(t, ed448TestVectorsJson)
	require.Len(t, vectors, 9)
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			suite, err := eddsa.Ed448(mustHex(t, vector.Context))
			require.NoError(t, err)
			runRFC8032Vector(t, suite, vector)

			if vector.Context == "" {
				return
			}
			// The context is bound into the signature: it does not verify without it.
			otherSuite, err := eddsa.Ed448(nil)
			require.NoError(t, err)
			otherScheme, err := eddsa.NewScheme(otherSuite, pcg.NewRandomised())
			require.NoError(t, err)
			signature, err := otherScheme.NewSignatureFromBytes(mustHex(t, vector.Signature))
			require.NoError(t, err)
			publicKey, err := otherScheme.NewPublicKeyFromBytes(mustHex(t, vector.PublicKey))
			require.NoError(t, err)
			verifier, err := otherScheme.Verifier()
			require.NoError(t, err)
			require.Error(t, verifier.Verify(signature, publicKey, mustHex(t, vector.Message)))
		})
	}
}

func runRFC8032Vector[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]](t *testing.T, suite *eddsa.Suite[GE, S], vector rfc8032TestVector) {
	t.Helper()

	scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
	require.NoError(t, err)
	seed := mustHex(t, vector.SecretKey)
	message := mustHex(t, vector.Message)
	expectedSignature := mustHex(t, vector.Signature)
	require.Len(t, seed, suite.SeedSize())
	require.Len(t, expectedSignature, suite.SignatureSize())

	// Key generation (Sections 5.1.5 and 5.2.5): the expanded key carries seed and prefix.
	keyGenerator, err := scheme.Keygen()
	require.NoError(t, err)
	sk, pk, err := keyGenerator.GenerateWithSeed(seed)
	require.NoError(t, err)
	require.Equal(t, mustHex(t, vector.PublicKey), pk.Value().Bytes())
	require.Equal(t, seed, sk.Seed())
	require.Len(t, sk.NonceKey(), suite.SeedSize())
	require.True(t, sk.AsSchnorrKey().PublicKey().Equal(pk))

	// Deterministic signing (Sections 5.1.6 and 5.2.6).
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	signature, err := signer.Sign(message)
	require.NoError(t, err)
	serialised, err := scheme.Variant().SerializeSignature(signature)
	require.NoError(t, err)
	require.Equal(t, expectedSignature, serialised)

	// Verification (Sections 5.1.7 and 5.2.7), from the signature object and from the RFC bytes.
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(signature, pk, message))
	decodedSignature, err := scheme.NewSignatureFromBytes(expectedSignature)
	require.NoError(t, err)
	decodedPublicKey, err := scheme.NewPublicKeyFromBytes(mustHex(t, vector.PublicKey))
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(decodedSignature, decodedPublicKey, message))
	require.NoError(t, verifier.BatchVerify(
		[]*eddsa.Signature[GE, S]{signature, decodedSignature},
		[]*eddsa.PublicKey[GE, S]{pk, decodedPublicKey},
		[]eddsa.Message{message, message},
	))

	// A modified message, signature or public key must not verify.
	tampered := append(slices.Clone(message), 0x01)
	require.Error(t, verifier.Verify(decodedSignature, decodedPublicKey, tampered))
	badSignature := slices.Clone(expectedSignature)
	badSignature[len(badSignature)/2] ^= 0x01
	if sig, err := scheme.NewSignatureFromBytes(badSignature); err == nil {
		require.Error(t, verifier.Verify(sig, decodedPublicKey, message))
	}
	_, otherPk, err := keyGenerator.Generate(pcg.NewRandomised())
	require.NoError(t, err)
	require.Error(t, verifier.Verify(decodedSignature, otherPk, message))

	// An expanded key serialises as its seed only and is re-expanded on
	// deserialisation, so it keeps signing deterministically.
	data, err := serde.MarshalCBOR(*sk)
	require.NoError(t, err)
	require.Contains(t, string(data), "seed")
	require.NotContains(t, string(data), "privateKey")
	decodedSk, err := serde.UnmarshalCBOR[*eddsa.PrivateKey[GE, S]](data)
	require.NoError(t, err)
	require.True(t, decodedSk.Equal(sk))
	decodedSigner, err := scheme.Signer(decodedSk)
	require.NoError(t, err)
	again, err := decodedSigner.Sign(message)
	require.NoError(t, err)
	require.True(t, again.Equal(signature))

	// A key built from the bare scalar has no nonce key: it signs with a random
	// nonce, which still verifies but differs from the deterministic signature.
	scalarOnlyKey, err := eddsa.NewPrivateKey[GE, S](sk.Value())
	require.NoError(t, err)
	require.True(t, scalarOnlyKey.PublicKey().Equal(pk), "the public key is derived from the scalar")
	require.Nil(t, scalarOnlyKey.Seed())
	require.Nil(t, scalarOnlyKey.NonceKey())
	require.False(t, scalarOnlyKey.Equal(sk))
	require.True(t, scalarOnlyKey.AsSchnorrKey().Equal(sk.AsSchnorrKey()))
	hedgedSigner, err := scheme.Signer(scalarOnlyKey)
	require.NoError(t, err)
	hedgedSignature, err := hedgedSigner.Sign(message)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(hedgedSignature, pk, message))
	require.False(t, hedgedSignature.R.Equal(signature.R))

	// A bare key serialises as scalar and public key and round-trips.
	data, err = serde.MarshalCBOR(*scalarOnlyKey)
	require.NoError(t, err)
	require.NotContains(t, string(data), "seed")
	decodedBare, err := serde.UnmarshalCBOR[*eddsa.PrivateKey[GE, S]](data)
	require.NoError(t, err)
	require.True(t, decodedBare.Equal(scalarOnlyKey))
}

func Test_NonceKeyHandling(t *testing.T) {
	t.Parallel()

	suite, err := eddsa.Ed448(nil)
	require.NoError(t, err)
	scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
	require.NoError(t, err)
	keyGenerator, err := scheme.Keygen()
	require.NoError(t, err)
	message := []byte("nonce key handling")

	// Random keys from the generator are expanded keys and sign deterministically.
	sk, pk, err := keyGenerator.Generate(pcg.NewRandomised())
	require.NoError(t, err)
	require.Len(t, sk.Seed(), suite.SeedSize())
	require.Len(t, sk.NonceKey(), suite.SeedSize())
	require.True(t, sk.Equal(sk.Clone()))
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	first, err := signer.Sign(message)
	require.NoError(t, err)
	second, err := signer.Sign(message)
	require.NoError(t, err)
	require.True(t, first.Equal(second))
	other, err := signer.Sign([]byte("another message"))
	require.NoError(t, err)
	require.False(t, first.R.Equal(other.R))

	// A key without a nonce key needs a PRNG.
	scalarOnlyKey, err := eddsa.NewPrivateKey[ed448Point, ed448Scalar](sk.Value())
	require.NoError(t, err)
	_, _, err = scheme.Variant().ComputeNonceCommitment(scalarOnlyKey, message, nil)
	require.Error(t, err)
	_, _, err = scheme.Variant().ComputeNonceCommitment(scalarOnlyKey, message, pcg.NewRandomised())
	require.NoError(t, err)

	// Seeds of the wrong length are rejected, also when deserialising.
	_, _, err = keyGenerator.GenerateWithSeed(make([]byte, 56))
	require.Error(t, err)
	data, err := serde.MarshalCBOR(map[string][]byte{"seed": make([]byte, 56)})
	require.NoError(t, err)
	_, err = serde.UnmarshalCBOR[*eddsa.PrivateKey[ed448Point, ed448Scalar]](data)
	require.Error(t, err)

	// Seed and scalar in one encoding are rejected as ambiguous.
	data, err = serde.MarshalCBOR(map[string]any{"seed": sk.Seed(), "privateKey": sk.Value(), "publicKey": pk.Value()})
	require.NoError(t, err)
	_, err = serde.UnmarshalCBOR[*eddsa.PrivateKey[ed448Point, ed448Scalar]](data)
	require.Error(t, err)
}

func Test_ScalarKeysFromGenerator(t *testing.T) {
	t.Parallel()

	suite, err := eddsa.Ed448(nil)
	require.NoError(t, err)
	scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
	require.NoError(t, err)
	keyGenerator, err := scheme.Keygen(eddsa.WithScalarKeys[ed448Point, ed448Scalar]())
	require.NoError(t, err)
	message := []byte("scalar keys")

	sk, pk, err := keyGenerator.Generate(pcg.NewRandomised())
	require.NoError(t, err)
	require.Nil(t, sk.Seed())
	require.Nil(t, sk.NonceKey())
	require.True(t, sk.PublicKey().Equal(pk))

	// Signatures are randomised but verify, also against each other's verifier.
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	first, err := signer.Sign(message)
	require.NoError(t, err)
	second, err := signer.Sign(message)
	require.NoError(t, err)
	require.False(t, first.R.Equal(second.R))
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(first, pk, message))
	require.NoError(t, verifier.Verify(second, pk, message))

	// The key serialises as scalar and public key and round-trips.
	data, err := serde.MarshalCBOR(*sk)
	require.NoError(t, err)
	require.NotContains(t, string(data), "seed")
	decoded, err := serde.UnmarshalCBOR[*eddsa.PrivateKey[ed448Point, ed448Scalar]](data)
	require.NoError(t, err)
	require.True(t, decoded.Equal(sk))

	// GenerateWithSeed still yields a seeded key.
	seeded, _, err := keyGenerator.GenerateWithSeed(make([]byte, suite.SeedSize()))
	require.NoError(t, err)
	require.NotNil(t, seeded.Seed())
	require.NotNil(t, seeded.NonceKey())
}

func Test_ScalarKeyFromSchnorrKey(t *testing.T) {
	t.Parallel()

	suite, err := eddsa.Ed448(nil)
	require.NoError(t, err)
	scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
	require.NoError(t, err)
	message := []byte("from a schnorr key")

	// A plain Schnorr key over edwards448, e.g. the output of a DKG.
	scalar, err := edwards448.NewScalarField().Random(pcg.NewRandomised())
	require.NoError(t, err)
	pk, err := schnorrlike.NewPublicKey(edwards448.NewPrimeSubGroup().ScalarBaseMul(scalar))
	require.NoError(t, err)
	schnorrKey, err := schnorrlike.NewPrivateKey(scalar, pk)
	require.NoError(t, err)

	sk, err := eddsa.NewPrivateKeyFromSchnorrKey(schnorrKey)
	require.NoError(t, err)
	require.Nil(t, sk.Seed())
	require.Nil(t, sk.NonceKey())
	require.True(t, sk.AsSchnorrKey().Equal(schnorrKey))
	_, err = eddsa.NewPrivateKeyFromSchnorrKey[ed448Point, ed448Scalar](nil)
	require.Error(t, err)

	// A Schnorr key whose public key does not match its scalar is rejected, both
	// by the schnorrlike constructor and, for a key assembled by hand, by eddsa.
	otherScalar, err := edwards448.NewScalarField().Random(pcg.NewRandomised())
	require.NoError(t, err)
	_, err = schnorrlike.NewPrivateKey(otherScalar, pk)
	require.Error(t, err)
	mismatched := &schnorrlike.PrivateKey[ed448Point, ed448Scalar]{
		PrivateKeyTrait: signatures.PrivateKeyTrait[ed448Point, ed448Scalar]{V: otherScalar, PublicKeyTrait: pk.PublicKeyTrait},
	}
	_, err = eddsa.NewPrivateKeyFromSchnorrKey(mismatched)
	require.Error(t, err)

	// Keys over a curve without EdDSA parameters cannot be created at all.
	k256Scalar, err := k256.NewScalarField().Random(pcg.NewRandomised())
	require.NoError(t, err)
	_, err = eddsa.NewPrivateKey[*k256.Point, *k256.Scalar](k256Scalar)
	require.Error(t, err)
	k256Pk, err := schnorrlike.NewPublicKey(k256.NewCurve().ScalarBaseMul(k256Scalar))
	require.NoError(t, err)
	k256Key, err := schnorrlike.NewPrivateKey(k256Scalar, k256Pk)
	require.NoError(t, err)
	_, err = eddsa.NewPrivateKeyFromSchnorrKey(k256Key)
	require.Error(t, err)

	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	signature, err := signer.Sign(message)
	require.NoError(t, err)
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(signature, pk, message))
}

func Test_Ed448RejectsLongContext(t *testing.T) {
	t.Parallel()

	_, err := eddsa.Ed448(make([]byte, 255))
	require.NoError(t, err)
	_, err = eddsa.Ed448(make([]byte, 256))
	require.Error(t, err)
}

func Test_SignatureDecodingRejectsNonCanonicalInput(t *testing.T) {
	t.Parallel()

	t.Run("Ed25519", func(t *testing.T) {
		t.Parallel()
		scheme, err := eddsa.NewScheme(eddsa.Ed25519(), pcg.NewRandomised())
		require.NoError(t, err)
		vector := loadVectors(t, ed25519TestVectorsJson)[0]
		testSignatureDecoding(t, scheme, mustHex(t, vector.Signature), edwards25519.NewScalarField().Order().BytesBE())

		// (0, -1) has order 2 and is not a valid R.
		smallOrder := slices.Concat(mustHex(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), mustHex(t, vector.Signature)[32:])
		_, err = scheme.NewSignatureFromBytes(smallOrder)
		require.Error(t, err)
	})

	t.Run("Ed448", func(t *testing.T) {
		t.Parallel()
		suite, err := eddsa.Ed448(nil)
		require.NoError(t, err)
		scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
		require.NoError(t, err)
		vector := loadVectors(t, ed448TestVectorsJson)[0]
		testSignatureDecoding(t, scheme, mustHex(t, vector.Signature), edwards448.NewScalarField().Order().BytesBE())

		// (1, 0) has order 4 and is not a valid R.
		smallOrder := slices.Clone(mustHex(t, vector.Signature))
		clear(smallOrder[:57])
		smallOrder[56] = 0x80
		_, err = scheme.NewSignatureFromBytes(smallOrder)
		require.Error(t, err)

		// S is padded with one zero byte, which must be zero.
		padded := slices.Clone(mustHex(t, vector.Signature))
		padded[113] = 0x01
		_, err = scheme.NewSignatureFromBytes(padded)
		require.Error(t, err)
	})
}

func testSignatureDecoding[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]](t *testing.T, scheme *eddsa.Scheme[GE, S], valid, orderBE []byte) {
	t.Helper()

	pointSize := scheme.Suite().SignatureSize() - scheme.Suite().SeedSize()
	_, err := scheme.NewSignatureFromBytes(valid)
	require.NoError(t, err)
	_, err = scheme.NewSignatureFromBytes(valid[:len(valid)-1])
	require.Error(t, err)
	_, err = scheme.NewSignatureFromBytes(append(slices.Clone(valid), 0))
	require.Error(t, err)

	// S = L is not canonical.
	nonCanonical := slices.Clone(valid)
	orderLE := slices.Clone(orderBE)
	slices.Reverse(orderLE)
	copy(nonCanonical[pointSize:], orderLE)
	_, err = scheme.NewSignatureFromBytes(nonCanonical)
	require.Error(t, err)

	// R = identity decodes but never verifies.
	identity := slices.Clone(valid)
	clear(identity[:pointSize])
	identity[0] = 0x01
	signature, err := scheme.NewSignatureFromBytes(identity)
	require.NoError(t, err)
	keyGenerator, err := scheme.Keygen()
	require.NoError(t, err)
	_, pk, err := keyGenerator.Generate(pcg.NewRandomised())
	require.NoError(t, err)
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	require.Error(t, verifier.Verify(signature, pk, []byte("message")))
}

func Test_PublicKeyDecodingRejectsInvalidPoints(t *testing.T) {
	t.Parallel()

	suite, err := eddsa.Ed448(nil)
	require.NoError(t, err)
	scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
	require.NoError(t, err)

	identity := make([]byte, 57)
	identity[0] = 0x01
	_, err = scheme.NewPublicKeyFromBytes(identity)
	require.Error(t, err)
	order4 := make([]byte, 57)
	order4[56] = 0x80
	_, err = scheme.NewPublicKeyFromBytes(order4)
	require.Error(t, err)
	_, err = scheme.NewPublicKeyFromBytes(identity[:56])
	require.Error(t, err)
}

func Test_RandomKeysRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("Ed25519", func(t *testing.T) {
		t.Parallel()
		testRandomKeysRoundTrip(t, eddsa.Ed25519())
	})
	t.Run("Ed448", func(t *testing.T) {
		t.Parallel()
		suite, err := eddsa.Ed448([]byte("bron"))
		require.NoError(t, err)
		testRandomKeysRoundTrip(t, suite)
	})
}

func testRandomKeysRoundTrip[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]](t *testing.T, suite *eddsa.Suite[GE, S]) {
	t.Helper()
	prng := pcg.NewRandomised()

	scheme, err := eddsa.NewScheme(suite, prng)
	require.NoError(t, err)
	keyGenerator, err := scheme.Keygen()
	require.NoError(t, err)
	sk, pk, err := keyGenerator.Generate(prng)
	require.NoError(t, err)
	require.True(t, sk.PublicKey().Equal(pk))

	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	message := []byte("eddsa round trip")
	signature, err := signer.Sign(message)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(signature, pk, message))

	serialised, err := scheme.Variant().SerializeSignature(signature)
	require.NoError(t, err)
	require.Len(t, serialised, suite.SignatureSize())
	decoded, err := scheme.NewSignatureFromBytes(serialised)
	require.NoError(t, err)
	require.True(t, decoded.R.Equal(signature.R))
	require.True(t, decoded.S.Equal(signature.S))
	decodedPk, err := scheme.NewPublicKeyFromBytes(pk.Value().Bytes())
	require.NoError(t, err)
	require.True(t, decodedPk.Equal(pk))
	require.NoError(t, verifier.Verify(decoded, decodedPk, message))

	// A partial-signature verifier with the same public key behaves like the plain one.
	partialVerifier, err := scheme.PartialSignatureVerifier(pk)
	require.NoError(t, err)
	require.NoError(t, partialVerifier.Verify(signature, pk, message))
	require.Equal(t, suite, scheme.Suite())
}

func Test_Ed448HashFuncIsShake256(t *testing.T) {
	t.Parallel()

	suite, err := eddsa.Ed448(nil)
	require.NoError(t, err)
	scheme, err := eddsa.NewScheme(suite, pcg.NewRandomised())
	require.NoError(t, err)
	require.Equal(t, eddsa.Ed448VariantType, scheme.Variant().Type())
	ed25519Scheme, err := eddsa.NewScheme(eddsa.Ed25519(), pcg.NewRandomised())
	require.NoError(t, err)
	require.Equal(t, eddsa.Ed25519VariantType, ed25519Scheme.Variant().Type())
	require.Equal(t, 64, ed25519Scheme.Variant().HashFunc()().Size())

	h := scheme.Variant().HashFunc()()
	require.Equal(t, 114, h.Size())
	_, err = h.Write([]byte("ed448"))
	require.NoError(t, err)
	first := h.Sum(nil)
	second := h.Sum([]byte{0xff})
	require.Equal(t, first, second[1:], "Sum must not consume the XOF state")

	expected := make([]byte, 114)
	shake := sha3.NewSHAKE256()
	_, _ = shake.Write([]byte("ed448"))
	_, _ = shake.Read(expected)
	require.True(t, bytes.Equal(expected, first))

	h.Reset()
	_, err = h.Write([]byte("ed448"))
	require.NoError(t, err)
	require.Equal(t, first, h.Sum(nil))
}
