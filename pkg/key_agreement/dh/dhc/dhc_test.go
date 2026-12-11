package dhc_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/curve25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p521"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/key_agreement/dh/dhc"
)

// TestDHC_BasicRoundtrip tests basic DH key agreement roundtrip
func TestDHC_BasicRoundtrip(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name   string
		tester func(t *testing.T)
	}{
		{"k256", func(t *testing.T) {
			t.Helper()
			testRoundtrip(t, k256.NewCurve())
		}},
		{"p256", func(t *testing.T) {
			t.Helper()
			testRoundtrip(t, p256.NewCurve())
		}},
		{"p521", func(t *testing.T) {
			t.Helper()
			testRoundtrip(t, p521.NewCurve())
		}},
		{"edwards25519", func(t *testing.T) {
			t.Helper()
			testRoundtrip(t, edwards25519.NewPrimeSubGroup())
		}},
		{"curve25519", func(t *testing.T) {
			t.Helper()
			testRoundtripCurve25519(t, curve25519.NewPrimeSubGroup())
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.tester(t)
		})
	}
}

// TestDHC_RFC5903_P521 checks the ECDH shared secret of RFC 5903, Section 8.3
// (521-bit random ECP group).
func TestDHC_RFC5903_P521(t *testing.T) {
	t.Parallel()

	const (
		iHex    = "0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A095AA85A30FE1C2952C6771D937BA9777F5957B2639BAB072462F68C27A57382D4A52"
		gixHex  = "0015417E84DBF28C0AD3C278713349DC7DF153C897A1891BD98BAB4357C9ECBEE1E3BF42E00B8E380AEAE57C2D107564941885942AF5A7F4601723C4195D176CED3E"
		giyHex  = "017CAE20B6641D2EEB695786D8C946146239D099E18E1D5A514C739D7CB4A10AD8A788015AC405D7799DC75E7B7D5B6CF2261A6A7F1507438BF01BEB6CA3926F9582"
		rHex    = "0145BA99A847AF43793FDD0E872E7CDFA16BE30FDC780F97BCCC3F078380201E9C677D600B343757A3BDBF2A3163E4C2F869CCA7458AA4A4EFFC311F5CB151685EB9"
		grxHex  = "00D0B3975AC4B799F5BEA16D5E13E9AF971D5E9B984C9F39728B5E5739735A219B97C356436ADC6E95BB0352F6BE64A6C2912D4EF2D0433CED2B6171640012D9460F"
		gryHex  = "015C68226383956E3BD066E797B623C27CE0EAC2F551A10C2C724D9852077B87220B6536C5C408A1D2AEBB8E86D678AE49CB57091F4732296579AB44FCD17F0FC56A"
		girxHex = "01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04D1427E73CA4BAA240A34786859810C06B3C715A3A8CC3151F2BEE417996D19F3DDEA"
	)
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}

	curve := p521.NewCurve()
	loadKeyPair := func(skHex, pkxHex, pkyHex string) (*dhc.ExtendedPrivateKey[*p521.Scalar], *dhc.PublicKey[*p521.Point, *p521.BaseFieldElement, *p521.Scalar]) {
		seed, err := dhc.NewPrivateKey(mustHex(skHex))
		require.NoError(t, err)
		sk, err := dhc.ExtendPrivateKey(seed, curve.ScalarField())
		require.NoError(t, err)
		pk, err := dhc.PublicKeyOf(curve, sk)
		require.NoError(t, err)
		require.Equal(t, mustHex("04"+pkxHex+pkyHex), pk.Value().ToUncompressed())
		return sk, pk
	}

	iSk, iPk := loadKeyPair(iHex, gixHex, giyHex)
	rSk, rPk := loadKeyPair(rHex, grxHex, gryHex)

	iShared, err := dhc.DeriveSharedSecret(iSk, rPk)
	require.NoError(t, err)
	rShared, err := dhc.DeriveSharedSecret(rSk, iPk)
	require.NoError(t, err)
	require.Equal(t, mustHex(girxHex), iShared.Bytes())
	require.Equal(t, mustHex(girxHex), rShared.Bytes())
}

// randomScalarSeed returns a random big-endian seed of the scalar size,
// truncated to the bit length of the field order so that it encodes a scalar
// (P-521 has a 521-bit order in 66 bytes).
func randomScalarSeed[S algebra.PrimeFieldElement[S]](t *testing.T, sf algebra.PrimeField[S]) []byte {
	t.Helper()

	seed := make([]byte, sf.ElementSize())
	_, err := pcg.NewRandomised().Read(seed)
	require.NoError(t, err)
	seed[0] &= byte(1<<((sf.BitLen()-1)%8+1)) - 1
	return seed
}

func testRoundtrip[P curves.Point[P, B, S], B algebra.FiniteFieldElement[B], S algebra.PrimeFieldElement[S]](t *testing.T, c curves.Curve[P, B, S]) {
	t.Helper()

	// Alice generates a key pair from random seed
	aliceSeed := randomScalarSeed(t, c.ScalarField())
	alicePrivateKeySeed, err := dhc.NewPrivateKey(aliceSeed)
	require.NoError(t, err)
	alicePrivateKey, err := dhc.ExtendPrivateKey(alicePrivateKeySeed, c.ScalarField())
	require.NoError(t, err)
	alicePublicKeyValue := c.ScalarBaseMul(alicePrivateKey.Value())
	alicePublicKey, err := dhc.NewPublicKey(alicePublicKeyValue)
	require.NoError(t, err)

	// Bob generates a key pair from random seed
	bobSeed := randomScalarSeed(t, c.ScalarField())
	bobPrivateKeySeed, err := dhc.NewPrivateKey(bobSeed)
	require.NoError(t, err)
	bobPrivateKey, err := dhc.ExtendPrivateKey(bobPrivateKeySeed, c.ScalarField())
	require.NoError(t, err)
	bobPublicKeyValue := c.ScalarBaseMul(bobPrivateKey.Value())
	bobPublicKey, err := dhc.NewPublicKey(bobPublicKeyValue)
	require.NoError(t, err)

	// Both parties derive shared secret
	aliceShared, err := dhc.DeriveSharedSecret(alicePrivateKey, bobPublicKey)
	require.NoError(t, err)
	require.NotNil(t, aliceShared)
	require.False(t, ct.SliceIsZero(aliceShared.Bytes()) == ct.True)

	bobShared, err := dhc.DeriveSharedSecret(bobPrivateKey, alicePublicKey)
	require.NoError(t, err)
	require.False(t, ct.SliceIsZero(bobShared.Bytes()) == ct.True)

	// Shared secrets should match
	require.Equal(t, aliceShared.Bytes(), bobShared.Bytes())
}

func testRoundtripCurve25519[P curves.Point[P, B, S], B algebra.FiniteFieldElement[B], S algebra.PrimeFieldElement[S]](t *testing.T, c curves.Curve[P, B, S]) {
	t.Helper()

	// Alice generates a key pair from random seed
	aliceSeed := make([]byte, 32)
	_, err := pcg.NewRandomised().Read(aliceSeed)
	require.NoError(t, err)
	alicePrivateKeySeed, err := dhc.NewPrivateKey(aliceSeed)
	require.NoError(t, err)
	alicePrivateKey, err := dhc.ExtendPrivateKey(alicePrivateKeySeed, c.ScalarField())
	require.NoError(t, err)
	alicePublicKeyValue := c.ScalarBaseMul(alicePrivateKey.Value())
	alicePublicKey, err := dhc.NewPublicKey(alicePublicKeyValue)
	require.NoError(t, err)

	// Bob generates a key pair from random seed
	bobSeed := make([]byte, 32)
	_, err = pcg.NewRandomised().Read(bobSeed)
	require.NoError(t, err)
	bobPrivateKeySeed, err := dhc.NewPrivateKey(bobSeed)
	require.NoError(t, err)
	bobPrivateKey, err := dhc.ExtendPrivateKey(bobPrivateKeySeed, c.ScalarField())
	require.NoError(t, err)
	bobPublicKeyValue := c.ScalarBaseMul(bobPrivateKey.Value())
	bobPublicKey, err := dhc.NewPublicKey(bobPublicKeyValue)
	require.NoError(t, err)

	// Both parties derive shared secret
	aliceShared, err := dhc.DeriveSharedSecret(alicePrivateKey, bobPublicKey)
	require.NoError(t, err)
	require.NotNil(t, aliceShared)
	require.False(t, ct.SliceIsZero(aliceShared.Bytes()) == ct.True)

	bobShared, err := dhc.DeriveSharedSecret(bobPrivateKey, alicePublicKey)
	require.NoError(t, err)
	require.False(t, ct.SliceIsZero(bobShared.Bytes()) == ct.True)

	// Shared secrets should match
	require.Equal(t, aliceShared.Bytes(), bobShared.Bytes())
}

// TestDHC_SerializationRoundtrip tests key serialisation and deserialization
func TestDHC_SerializationRoundtrip(t *testing.T) {
	t.Parallel()

	t.Run("X25519", func(t *testing.T) {
		t.Parallel()
		sf := curve25519.NewScalarField()
		curve := curve25519.NewPrimeSubGroup()

		// Generate a random scalar
		scalar, err := sf.Random(pcg.NewRandomised())
		require.NoError(t, err)

		// Create extended private key
		privSeed, err := dhc.NewPrivateKey(scalar.Bytes())
		require.NoError(t, err)
		privKey, err := dhc.ExtendPrivateKey(privSeed, sf)
		require.NoError(t, err)

		// Serialise
		privBytes, err := dhc.SerialiseExtendedPrivateKey(privKey)
		require.NoError(t, err)
		require.NotEmpty(t, privBytes)

		// Create public key
		pubPoint := curve.ScalarBaseMul(scalar)
		pubKey, err := dhc.NewPublicKey(pubPoint)
		require.NoError(t, err)

		// Serialise public key
		pubBytes, err := dhc.SerialisePublicKey(pubKey)
		require.NoError(t, err)
		require.NotEmpty(t, pubBytes)
		require.Len(t, pubBytes, 32, "X25519 public key should be 32 bytes")
	})

	t.Run("P256", func(t *testing.T) {
		t.Parallel()
		curve := p256.NewCurve()

		// Generate a random scalar
		scalar, err := curve.ScalarField().Random(pcg.NewRandomised())
		require.NoError(t, err)

		// Create extended private key
		privSeed, err := dhc.NewPrivateKey(scalar.Bytes())
		require.NoError(t, err)
		privKey, err := dhc.ExtendPrivateKey(privSeed, curve.ScalarField())
		require.NoError(t, err)

		// Serialise
		privBytes, err := dhc.SerialiseExtendedPrivateKey(privKey)
		require.NoError(t, err)
		require.NotEmpty(t, privBytes)

		// Create public key
		pubPoint := curve.ScalarBaseMul(scalar)
		pubKey, err := dhc.NewPublicKey(pubPoint)
		require.NoError(t, err)

		// Serialise public key
		pubBytes, err := dhc.SerialisePublicKey(pubKey)
		require.NoError(t, err)
		require.NotEmpty(t, pubBytes)
		require.Len(t, pubBytes, 65, "P-256 uncompressed public key should be 65 bytes")
	})
}

// TestDHC_ExtendPrivateKey tests the ExtendPrivateKey functionality
func TestDHC_ExtendPrivateKey(t *testing.T) {
	t.Parallel()

	t.Run("X25519", func(t *testing.T) {
		t.Parallel()
		sf := curve25519.NewScalarField()

		// Create a private key from random bytes
		privBytes := make([]byte, 32)
		_, err := pcg.NewRandomised().Read(privBytes)
		require.NoError(t, err)

		pk, err := dhc.NewPrivateKey(privBytes)
		require.NoError(t, err)

		// Extend it
		extPk, err := dhc.ExtendPrivateKey(pk, sf)
		require.NoError(t, err)
		require.NotNil(t, extPk)
		require.False(t, extPk.Value().IsZero())
	})

	t.Run("P256", func(t *testing.T) {
		t.Parallel()
		curve := p256.NewCurve()
		sf := curve.ScalarField()

		// Create a private key from random bytes
		privBytes := make([]byte, 32)
		_, err := pcg.NewRandomised().Read(privBytes)
		require.NoError(t, err)

		pk, err := dhc.NewPrivateKey(privBytes)
		require.NoError(t, err)

		// Extend it
		extPk, err := dhc.ExtendPrivateKey(pk, sf)
		require.NoError(t, err)
		require.NotNil(t, extPk)
		require.False(t, extPk.Value().IsZero())
	})
}

// TestDHC_InvalidInputs tests error handling for invalid inputs
func TestDHC_InvalidInputs(t *testing.T) {
	t.Parallel()

	t.Run("ZeroPrivateKey", func(t *testing.T) {
		t.Parallel()
		_, err := dhc.NewPrivateKey(make([]byte, 32))
		require.Error(t, err, "Should reject all-zero private key")
	})

	t.Run("InvalidPublicKey", func(t *testing.T) {
		t.Parallel()
		curve := p256.NewCurve()

		// Identity point should be rejected
		_, err := dhc.NewPublicKey(curve.OpIdentity())
		require.Error(t, err, "Should reject identity point")
	})
}

// TestDHC_Type tests the Type() method
func TestDHC_Type(t *testing.T) {
	t.Parallel()
	privBytes := make([]byte, 32)
	privBytes[0] = 1
	pk, err := dhc.NewPrivateKey(privBytes)
	require.NoError(t, err)
	require.Equal(t, dhc.Type, pk.Type())

	sf := curve25519.NewScalarField()
	extPk, err := dhc.ExtendPrivateKey(pk, sf)
	require.NoError(t, err)
	require.Equal(t, dhc.Type, extPk.Type())
}

// TestDHC_Equality tests the Equal() methods
func TestDHC_Equality(t *testing.T) {
	t.Parallel()

	t.Run("PrivateKeyEquality", func(t *testing.T) {
		t.Parallel()
		privBytes := make([]byte, 32)
		privBytes[0] = 1
		pk1, err := dhc.NewPrivateKey(privBytes)
		require.NoError(t, err)

		pk2, err := dhc.NewPrivateKey(privBytes)
		require.NoError(t, err)

		require.True(t, pk1.Equal(pk2))

		// Different bytes
		privBytes[0] = 2
		pk3, err := dhc.NewPrivateKey(privBytes)
		require.NoError(t, err)

		require.False(t, pk1.Equal(pk3))
	})

	t.Run("ExtendedPrivateKeyEquality", func(t *testing.T) {
		t.Parallel()
		sf := curve25519.NewScalarField()
		scalar1, err := sf.Random(pcg.NewRandomised())
		require.NoError(t, err)

		privSeed1, err := dhc.NewPrivateKey(scalar1.Bytes())
		require.NoError(t, err)
		extPk1, err := dhc.ExtendPrivateKey(privSeed1, sf)
		require.NoError(t, err)

		privSeed2, err := dhc.NewPrivateKey(scalar1.Bytes())
		require.NoError(t, err)
		extPk2, err := dhc.ExtendPrivateKey(privSeed2, sf)
		require.NoError(t, err)

		require.True(t, extPk1.Equal(extPk2))

		scalar2, err := sf.Random(pcg.NewRandomised())
		require.NoError(t, err)
		privSeed3, err := dhc.NewPrivateKey(scalar2.Bytes())
		require.NoError(t, err)
		extPk3, err := dhc.ExtendPrivateKey(privSeed3, sf)
		require.NoError(t, err)

		require.False(t, extPk1.Equal(extPk3))
	})
}
