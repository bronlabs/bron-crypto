package main

import (
	"testing"
)

func TestComputeRootOfUnity(t *testing.T) {
	t.Parallel()

	// The expected roots are the constants of the fp.gen.go/fq.gen.go of each
	// curve, so that a change of the search is visible here before regenerating.
	tests := []struct {
		name        string
		modulus     string
		rootOfUnity string
	}{
		{"k256 Fp", "2^256 - 2^32 - 977", "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"},
		{"k256 Fq", "2^256 - 432420386565659656852420866394968145599", "0d1f8eab98dcd1aca7dc810e065710cbb96e9abebbe451fa15b4f83d2d2ad232"},
		{"p256 Fp", "2^256 - 2^224 + 2^192 + 2^96 - 1", "ffffffff00000001000000000000000000000000fffffffffffffffffffffffe"},
		{"p256 Fq", "2^256 - 2^224 + 2^192 - 89188191075325690597107910205041859247", "ffc97f062a770992ba807ace842a3dfc1546cad004378daf0592d7fbb41e6602"},
		{"edwards25519 Fp", "2^255 - 19", "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0"},
		{"edwards25519 Fq", "0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", "094a7310e07981e77d3d6d60abc1c27a0ef0565342ce83febe8775dfebbe07d4"},
		{"pasta Fp", "2^254 + 45560315531419706090280762371685220353", "2bce74deac30ebda362120830561f81aea322bf2b7bb7584bdad6fabd87ea32f"},
		{"pasta Fq", "2^254 + 45560315531506369815346746415080538113", "2de6a9b8746d3f589e5c4dfd492ae26e9bb97ea3c106f049a70e2c1102b6d05f"},
		{"bls12381 Fp", "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaa"},
		{"bls12381 Fq", "0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001", "0212d79e5b416b6f0fd56dc8d168d6c0c4024ff270b3e0941b788f500b912f1f"},
		{"p521 Fp", "2^521 - 1", "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rootOfUnity, modulus := ComputeRootOfUnity(tc.modulus)
			if got := hexBE(rootOfUnity, uint64((modulus.BitLen()+7)/8)); got != tc.rootOfUnity {
				t.Fatalf("root of unity %s, want %s", got, tc.rootOfUnity)
			}
		})
	}
}

func TestParseModulusRejectsComposite(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic on a composite modulus")
		}
	}()
	ComputeRootOfUnity("2^256 - 2^32 - 976")
}
