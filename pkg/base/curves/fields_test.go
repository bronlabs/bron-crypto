package curves_test

import (
	"bytes"
	"math/big"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	edwards25519Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519/impl"
	k256Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/k256/impl"
	p256Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/p256/impl"
	p521Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/p521/impl"
	bls12381Impl "github.com/bronlabs/bron-crypto/pkg/base/curves/pairable/bls12381/impl"
	pastaImpl "github.com/bronlabs/bron-crypto/pkg/base/curves/pasta/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
)

type fieldElement interface {
	SetBytes(data []byte) ct.Bool
	SetBytesWide(data []byte) ct.Bool
	Bytes() []byte
}

type fieldTestCase struct {
	name       string
	newElement func() fieldElement
	modulus    []byte
	size       int
	wideSize   int
}

var fieldTestCases = []fieldTestCase{
	{"p256 Fp", func() fieldElement { return new(p256Impl.Fp) }, p256Impl.FpModulus[:], p256Impl.FpBytes, p256Impl.FpWideBytes},
	{"p256 Fq", func() fieldElement { return new(p256Impl.Fq) }, p256Impl.FqModulus[:], p256Impl.FqBytes, p256Impl.FqWideBytes},
	{"p521 Fp", func() fieldElement { return new(p521Impl.Fp) }, p521Impl.FpModulus[:], p521Impl.FpBytes, p521Impl.FpWideBytes},
	{"p521 Fq", func() fieldElement { return new(p521Impl.Fq) }, p521Impl.FqModulus[:], p521Impl.FqBytes, p521Impl.FqWideBytes},
	{"k256 Fp", func() fieldElement { return new(k256Impl.Fp) }, k256Impl.FpModulus[:], k256Impl.FpBytes, k256Impl.FpWideBytes},
	{"k256 Fq", func() fieldElement { return new(k256Impl.Fq) }, k256Impl.FqModulus[:], k256Impl.FqBytes, k256Impl.FqWideBytes},
	{"bls12381 Fp", func() fieldElement { return new(bls12381Impl.Fp) }, bls12381Impl.FpModulus[:], bls12381Impl.FpBytes, bls12381Impl.FpWideBytes},
	{"bls12381 Fq", func() fieldElement { return new(bls12381Impl.Fq) }, bls12381Impl.FqModulus[:], bls12381Impl.FqBytes, bls12381Impl.FqWideBytes},
	{"pasta Fp", func() fieldElement { return new(pastaImpl.Fp) }, pastaImpl.FpModulus[:], pastaImpl.FpBytes, pastaImpl.FpWideBytes},
	{"pasta Fq", func() fieldElement { return new(pastaImpl.Fq) }, pastaImpl.FqModulus[:], pastaImpl.FqBytes, pastaImpl.FqWideBytes},
	{"edwards25519 Fp", func() fieldElement { return new(edwards25519Impl.Fp) }, edwards25519Impl.FpModulus[:], edwards25519Impl.FpBytes, edwards25519Impl.FpWideBytes},
	{"edwards25519 Fq", func() fieldElement { return new(edwards25519Impl.Fq) }, edwards25519Impl.FqModulus[:], edwards25519Impl.FqBytes, edwards25519Impl.FqWideBytes},
}

func Test_FieldSetBytesRejectsNonCanonical(t *testing.T) {
	t.Parallel()

	for _, tc := range fieldTestCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			modulus := make([]byte, tc.size)
			copy(modulus, tc.modulus)
			maxCanonical := slices.Clone(modulus)
			maxCanonical[0]--

			zero := make([]byte, tc.size)
			e := tc.newElement()
			require.Equal(t, ct.True, e.SetBytes(zero))
			require.Equal(t, zero, e.Bytes())

			e = tc.newElement()
			require.Equal(t, ct.True, e.SetBytes(maxCanonical))
			require.Equal(t, maxCanonical, e.Bytes())

			require.Equal(t, ct.False, tc.newElement().SetBytes(modulus))
			require.Equal(t, ct.False, tc.newElement().SetBytes(bytes.Repeat([]byte{0xff}, tc.size)))
		})
	}
}

func Test_FieldSetBytesWideMatchesBigInt(t *testing.T) {
	t.Parallel()

	for _, tc := range fieldTestCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prng := pcg.NewRandomised()

			modulus := new(big.Int).SetBytes(slices.Clone(sliceReversed(tc.modulus)))
			require.Equal(t, ct.False, tc.newElement().SetBytesWide(make([]byte, tc.wideSize+1)))
			for _, length := range []int{0, 1, tc.size - 1, tc.size, tc.size + 1, tc.wideSize - 1, tc.wideSize} {
				for _, fill := range []byte{0x00, 0xff, 0x80} {
					wide := make([]byte, length)
					if fill == 0x80 {
						_, err := prng.Read(wide)
						require.NoError(t, err)
					} else {
						wide = bytes.Repeat([]byte{fill}, length)
					}

					expected := new(big.Int).SetBytes(sliceReversed(wide))
					expected.Mod(expected, modulus)
					expectedLE := make([]byte, tc.size)
					expected.FillBytes(expectedLE)
					slices.Reverse(expectedLE)

					e := tc.newElement()
					require.Equal(t, ct.True, e.SetBytesWide(wide), "length %d fill %#x", length, fill)
					require.Equal(t, expectedLE, e.Bytes(), "length %d fill %#x", length, fill)
				}
			}
		})
	}
}

func sliceReversed(b []byte) []byte {
	out := slices.Clone(b)
	slices.Reverse(out)
	return out
}

func Test_Edwards25519FpSetBytesWideReducesNonCanonicalHalves(t *testing.T) {
	t.Parallel()

	wide := make([]byte, edwards25519Impl.FpWideBytes)
	copy(wide, edwards25519Impl.FpModulus[:])
	copy(wide[edwards25519Impl.FpBytes:], edwards25519Impl.FpModulus[:])

	var e edwards25519Impl.Fp
	require.Equal(t, ct.True, e.SetBytesWide(wide))
	require.Equal(t, make([]byte, edwards25519Impl.FpBytes), e.Bytes())
}
