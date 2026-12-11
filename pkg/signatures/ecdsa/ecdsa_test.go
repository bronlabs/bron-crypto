package ecdsa_test

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p256"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/p384"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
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

func Test_RFC6979_P384(t *testing.T) {
	t.Parallel()

	type testVector struct {
		message string
		hashId  crypto.Hash
		r       string
		s       string
	}

	// RFC 6979, Appendix A.2.6: ECDSA, 384 Bits (Prime Field).
	curve := p384.NewCurve()
	skHex := "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"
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
			r:       "EC748D839243D6FBEF4FC5C4859A7DFFD7F3ABDDF72014540C16D73309834FA37B9BA002899F6FDA3A4A9386790D4EB2",
			s:       "A3BCFA947BEEF4732BF247AC17F71676CB31A847B9FF0CBC9C9ED4C1A5B3FACF26F49CA031D4857570CCB5CA4424A443",
		},
		{
			message: "sample",
			hashId:  crypto.SHA224,
			r:       "42356E76B55A6D9B4631C865445DBE54E056D3B3431766D0509244793C3F9366450F76EE3DE43F5A125333A6BE060122",
			s:       "9DA0C81787064021E78DF658F2FBB0B042BF304665DB721F077A4298B095E4834C082C03D83028EFBF93A3C23940CA8D",
		},
		{
			message: "sample",
			hashId:  crypto.SHA256,
			r:       "21B13D1E013C7FA1392D03C5F99AF8B30C570C6F98D4EA8E354B63A21D3DAA33BDE1E888E63355D92FA2B3C36D8FB2CD",
			s:       "F3AA443FB107745BF4BD77CB3891674632068A10CA67E3D45DB2266FA7D1FEEBEFDC63ECCD1AC42EC0CB8668A4FA0AB0",
		},
		{
			message: "sample",
			hashId:  crypto.SHA384,
			r:       "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
			s:       "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
		},
		{
			message: "sample",
			hashId:  crypto.SHA512,
			r:       "ED0959D5880AB2D869AE7F6C2915C6D60F96507F9CB3E047C0046861DA4A799CFE30F35CC900056D7C99CD7882433709",
			s:       "512C8CCEEE3890A84058CE1E22DBC2198F42323CE8ACA9135329F03C068E5112DC7CC3EF3446DEFCEB01A45C2667FDD5",
		},
		{
			message: "test",
			hashId:  crypto.SHA1,
			r:       "4BC35D3A50EF4E30576F58CD96CE6BF638025EE624004A1F7789A8B8E43D0678ACD9D29876DAF46638645F7F404B11C7",
			s:       "D5A6326C494ED3FF614703878961C0FDE7B2C278F9A65FD8C4B7186201A2991695BA1C84541327E966FA7B50F7382282",
		},
		{
			message: "test",
			hashId:  crypto.SHA224,
			r:       "E8C9D0B6EA72A0E7837FEA1D14A1A9557F29FAA45D3E7EE888FC5BF954B5E62464A9A817C47FF78B8C11066B24080E72",
			s:       "07041D4A7A0379AC7232FF72E6F77B6DDB8F09B16CCE0EC3286B2BD43FA8C6141C53EA5ABEF0D8231077A04540A96B66",
		},
		{
			message: "test",
			hashId:  crypto.SHA256,
			r:       "6D6DEFAC9AB64DABAFE36C6BF510352A4CC27001263638E5B16D9BB51D451559F918EEDAF2293BE5B475CC8F0188636B",
			s:       "2D46F3BECBCC523D5F1A1256BF0C9B024D879BA9E838144C8BA6BAEB4B53B47D51AB373F9845C0514EEFB14024787265",
		},
		{
			message: "test",
			hashId:  crypto.SHA384,
			r:       "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
			s:       "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
		},
		{
			message: "test",
			hashId:  crypto.SHA512,
			r:       "A0D5D090C9980FAF3C2CE57B7AE951D31977DD11C775D314AF55F76C676447D06FB6495CD21B4B6E340FC236584FB277",
			s:       "976984E59B4C77B0E8E4460DCA3D9F20E07B9BB1F63BEEFAF576F6B2E8B224634A2092CD3792E0159AD9CEE37659C736",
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

		verifier, err := ecdsa.NewVerifier(suite)
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(signature, publicKey, []byte(v.message)))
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
