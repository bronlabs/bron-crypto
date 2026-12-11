package ecdsa_test

import (
	"crypto"
	nativeEcdsa "crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p521"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"

	_ "embed"
)

func Test_HappyPath(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	hashFunc := sha256.New
	suite, err := ecdsa.NewSuite(curve, hashFunc)
	require.NoError(t, err)
	var message [64]byte
	_, err = io.ReadFull(prng, message[:])
	require.NoError(t, err)

	skValue, err := k256.NewScalarField().Random(prng)
	require.NoError(t, err)
	pkValue := k256.NewCurve().ScalarBaseMul(skValue)

	pk, err := ecdsa.NewPublicKey(pkValue)
	require.NoError(t, err)
	sk, err := ecdsa.NewPrivateKey(skValue, pk)
	require.NoError(t, err)

	scheme, err := ecdsa.NewScheme(suite, prng)
	require.NoError(t, err)
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	signature, err := signer.Sign(message[:])
	require.NoError(t, err)
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	err = verifier.Verify(signature, pk, message[:])
	require.NoError(t, err)

	recoveredPk, err := ecdsa.RecoverPublicKey(suite, signature, message[:])
	require.NoError(t, err)
	require.True(t, recoveredPk.Equal(pk))
}

func Test_HappyPathSha3(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	hashFunc := sha3.New256
	suite, err := ecdsa.NewSuite(curve, hashFunc)
	require.NoError(t, err)
	var message [64]byte
	_, err = io.ReadFull(prng, message[:])
	require.NoError(t, err)

	skValue, err := k256.NewScalarField().Random(prng)
	require.NoError(t, err)
	pkValue := k256.NewCurve().ScalarBaseMul(skValue)

	pk, err := ecdsa.NewPublicKey(pkValue)
	require.NoError(t, err)
	sk, err := ecdsa.NewPrivateKey(skValue, pk)
	require.NoError(t, err)

	scheme, err := ecdsa.NewScheme(suite, prng)
	require.NoError(t, err)
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	signature, err := signer.Sign(message[:])
	require.NoError(t, err)
	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	err = verifier.Verify(signature, pk, message[:])
	require.NoError(t, err)

	recoveredPk, err := ecdsa.RecoverPublicKey(suite, signature, message[:])
	require.NoError(t, err)
	require.True(t, recoveredPk.Equal(pk))
}

func Test_DeterministicHappyPath(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	hashId := crypto.SHA256
	curve := p256.NewCurve()
	suite, err := ecdsa.NewDeterministicSuite(curve, hashId)
	require.NoError(t, err)
	var message [64]byte
	_, err = io.ReadFull(prng, message[:])
	require.NoError(t, err)

	skValue, err := p256.NewScalarField().Random(prng)
	require.NoError(t, err)
	pkValue := p256.NewCurve().ScalarBaseMul(skValue)

	pk, err := ecdsa.NewPublicKey(pkValue)
	require.NoError(t, err)
	sk, err := ecdsa.NewPrivateKey(skValue, pk)
	require.NoError(t, err)

	scheme, err := ecdsa.NewScheme(suite, prng)
	require.NoError(t, err)
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)
	signature1, err := signer.Sign(message[:])
	require.NoError(t, err)
	signature2, err := signer.Sign(message[:])
	require.NoError(t, err)

	verifier, err := scheme.Verifier()
	require.NoError(t, err)
	err = verifier.Verify(signature1, pk, message[:])
	require.NoError(t, err)
	err = verifier.Verify(signature2, pk, message[:])
	require.NoError(t, err)

	require.True(t, signature1.Equal(signature2))

	recoveredPk1, err := ecdsa.RecoverPublicKey(suite, signature1, message[:])
	require.NoError(t, err)
	require.True(t, recoveredPk1.Equal(pk))

	recoveredPk2, err := ecdsa.RecoverPublicKey(suite, signature2, message[:])
	require.NoError(t, err)
	require.True(t, recoveredPk2.Equal(pk))
}

func Test_NilEllipticConversions(t *testing.T) {
	t.Parallel()

	var pk *ecdsa.PublicKey[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	var sk *ecdsa.PrivateKey[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	var sig *ecdsa.Signature[*k256.Scalar]

	_, err := pk.ToElliptic()
	require.Error(t, err)

	_, err = sk.ToElliptic()
	require.Error(t, err)

	r, s := sig.ToElliptic()
	require.Nil(t, r)
	require.Nil(t, s)
}

func Test_RFC6979(t *testing.T) {
	t.Parallel()

	type testVector struct {
		message string
		hashId  crypto.Hash
		r       string
		s       string
	}

	curve := p256.NewCurve()
	skHex := "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"
	skBytes, err := hex.DecodeString(skHex)
	require.NoError(t, err)
	skValue, err := curve.ScalarField().FromWideBytes(skBytes)
	require.NoError(t, err)
	pkValue := curve.ScalarBaseMul(skValue)

	publicKey, err := ecdsa.NewPublicKey(pkValue)
	require.NoError(t, err)
	secretKey, err := ecdsa.NewPrivateKey(skValue, publicKey)
	require.NoError(t, err)

	testVectors := []testVector{
		{
			message: "sample",
			hashId:  crypto.SHA1,
			r:       "61340C88C3AAEBEB4F6D667F672CA9759A6CCAA9FA8811313039EE4A35471D32",
			s:       "6D7F147DAC089441BB2E2FE8F7A3FA264B9C475098FDCF6E00D7C996E1B8B7EB",
		},
		{
			message: "sample",
			hashId:  crypto.SHA224,
			r:       "53B2FFF5D1752B2C689DF257C04C40A587FABABB3F6FC2702F1343AF7CA9AA3F",
			s:       "B9AFB64FDC03DC1A131C7D2386D11E349F070AA432A4ACC918BEA988BF75C74C",
		},
		{
			message: "sample",
			hashId:  crypto.SHA256,
			r:       "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
			s:       "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
		},
		{
			message: "sample",
			hashId:  crypto.SHA384,
			r:       "0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719",
			s:       "4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954",
		},
		{
			message: "sample",
			hashId:  crypto.SHA512,
			r:       "8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00",
			s:       "2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE",
		},
		{
			message: "test",
			hashId:  crypto.SHA1,
			r:       "0CBCC86FD6ABD1D99E703E1EC50069EE5C0B4BA4B9AC60E409E8EC5910D81A89",
			s:       "01B9D7B73DFAA60D5651EC4591A0136F87653E0FD780C3B1BC872FFDEAE479B1",
		},
		{
			message: "test",
			hashId:  crypto.SHA224,
			r:       "C37EDB6F0AE79D47C3C27E962FA269BB4F441770357E114EE511F662EC34A692",
			s:       "C820053A05791E521FCAAD6042D40AEA1D6B1A540138558F47D0719800E18F2D",
		},
		{
			message: "test",
			hashId:  crypto.SHA256,
			r:       "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
			s:       "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
		},
		{
			message: "test",
			hashId:  crypto.SHA384,
			r:       "83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6",
			s:       "8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C",
		},
		{
			message: "test",
			hashId:  crypto.SHA512,
			r:       "461D93F31B6540894788FD206C07CFA0CC35F46FA3C91816FFF1040AD1581A04",
			s:       "39AF9F15DE0DB8D97E72719C74820D304CE5226E32DEDAE67519E840D1194E55",
		},
	}

	for _, v := range testVectors {
		suite, err := ecdsa.NewDeterministicSuite(curve, v.hashId)
		require.NoError(t, err)
		signer, err := ecdsa.NewSigner(suite, secretKey, nil)
		require.NoError(t, err)
		signature, err := signer.Sign([]byte(v.message))
		require.NoError(t, err)

		require.Equal(t, v.r, strings.ToUpper(hex.EncodeToString(signature.R().Bytes())))
		require.Equal(t, v.s, strings.ToUpper(hex.EncodeToString(signature.S().Bytes())))
	}
}

type rfc6979TestVectors struct {
	Curve      string `json:"curve"`
	PrivateKey string `json:"privateKey"`
	PublicKey  struct {
		X string `json:"x"`
		Y string `json:"y"`
	} `json:"publicKey"`
	Vectors []struct {
		Message string `json:"message"`
		Hash    string `json:"hash"`
		R       string `json:"r"`
		S       string `json:"s"`
	} `json:"vectors"`
}

//go:embed testvectors/rfc6979_p521.json
var rfc6979P521TestVectorsJson string

var rfc6979Hashes = map[string]crypto.Hash{
	"SHA-1":   crypto.SHA1,
	"SHA-224": crypto.SHA224,
	"SHA-256": crypto.SHA256,
	"SHA-384": crypto.SHA384,
	"SHA-512": crypto.SHA512,
}

// Test_RFC6979_P521 checks the vectors of RFC 6979, Appendix A.2.7 (ECDSA,
// 521 Bits (Prime Field)), stored as 66-byte big-endian hex.
func Test_RFC6979_P521(t *testing.T) {
	t.Parallel()

	var testVectors rfc6979TestVectors
	require.NoError(t, json.Unmarshal([]byte(rfc6979P521TestVectorsJson), &testVectors))
	require.Equal(t, "P-521", testVectors.Curve)

	curve := p521.NewCurve()
	skBytes, err := hex.DecodeString(testVectors.PrivateKey)
	require.NoError(t, err)
	skValue, err := curve.ScalarField().FromBytes(skBytes)
	require.NoError(t, err)
	pkValue := curve.ScalarBaseMul(skValue)
	ux, err := pkValue.AffineX()
	require.NoError(t, err)
	uy, err := pkValue.AffineY()
	require.NoError(t, err)
	require.Equal(t, testVectors.PublicKey.X, hex.EncodeToString(ux.Bytes()))
	require.Equal(t, testVectors.PublicKey.Y, hex.EncodeToString(uy.Bytes()))

	publicKey, err := ecdsa.NewPublicKey(pkValue)
	require.NoError(t, err)
	secretKey, err := ecdsa.NewPrivateKey(skValue, publicKey)
	require.NoError(t, err)
	nativePublicKey, err := publicKey.ToElliptic()
	require.NoError(t, err)

	for _, v := range testVectors.Vectors {
		t.Run(v.Hash+"/"+v.Message, func(t *testing.T) {
			t.Parallel()

			hashId, ok := rfc6979Hashes[v.Hash]
			require.True(t, ok, "unknown hash %q", v.Hash)
			suite, err := ecdsa.NewDeterministicSuite(curve, hashId)
			require.NoError(t, err)
			signer, err := ecdsa.NewSigner(suite, secretKey, nil)
			require.NoError(t, err)
			signature, err := signer.Sign([]byte(v.Message))
			require.NoError(t, err)

			require.Equal(t, v.R, hex.EncodeToString(signature.R().Bytes()))
			require.Equal(t, v.S, hex.EncodeToString(signature.S().Bytes()))

			verifier, err := ecdsa.NewVerifier(suite)
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(signature, publicKey, []byte(v.Message)))

			// The signature must also verify with the standard library's P-521.
			digest := hashId.New()
			digest.Write([]byte(v.Message))
			nativeR, nativeS := signature.ToElliptic()
			require.True(t, nativeEcdsa.Verify(nativePublicKey, digest.Sum(nil), nativeR, nativeS))
		})
	}
}

func Test_VerifyNonMalleably(t *testing.T) {
	t.Parallel()
	prng := pcg.NewRandomised()
	curve := k256.NewCurve()
	suite, err := ecdsa.NewSuite(curve, sha256.New)
	require.NoError(t, err)

	var message [64]byte
	_, err = io.ReadFull(prng, message[:])
	require.NoError(t, err)

	skValue, err := k256.NewScalarField().Random(prng)
	require.NoError(t, err)
	pkValue := k256.NewCurve().ScalarBaseMul(skValue)
	pk, err := ecdsa.NewPublicKey(pkValue)
	require.NoError(t, err)
	sk, err := ecdsa.NewPrivateKey(skValue, pk)
	require.NoError(t, err)

	scheme, err := ecdsa.NewScheme(suite, prng)
	require.NoError(t, err)
	signer, err := scheme.Signer(sk)
	require.NoError(t, err)

	signature, err := signer.Sign(message[:])
	require.NoError(t, err)

	// Build the two canonical forms of the same signature:
	// low-s  := Normalise(signature)
	// high-s := (r, n-s, v^1) relative to low-s; this is the classic BIP-62 malleation.
	lowS := signature.Clone()
	lowS.Normalise()
	require.True(t, lowS.IsNormalized())

	var flippedV *int
	if lowS.V() != nil {
		fv := *lowS.V() ^ 1
		flippedV = &fv
	}
	highS, err := ecdsa.NewSignature(lowS.R(), lowS.S().Neg(), flippedV)
	require.NoError(t, err)
	require.False(t, highS.IsNormalized())
	require.False(t, lowS.Equal(highS))

	defaultVerifier, err := scheme.Verifier()
	require.NoError(t, err)
	require.NoError(t, defaultVerifier.Verify(lowS, pk, message[:]), "default verifier must accept low-s")
	require.NoError(t, defaultVerifier.Verify(highS, pk, message[:]), "default verifier accepts high-s (malleability baseline)")

	nonMalleableVerifier, err := scheme.Verifier(ecdsa.VerifyNonMalleably[*k256.Point, *k256.BaseFieldElement, *k256.Scalar])
	require.NoError(t, err)
	require.NoError(t, nonMalleableVerifier.Verify(lowS, pk, message[:]), "non-malleable verifier must accept low-s")

	err = nonMalleableVerifier.Verify(highS, pk, message[:])
	require.Error(t, err, "non-malleable verifier must reject high-s")
	require.ErrorIs(t, err, signatures.ErrVerificationFailed)
}
