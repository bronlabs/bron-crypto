package ot_test

import (
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/ot"
)

func blockFromHex(t *testing.T, s string) ot.Block {
	t.Helper()
	raw, err := hex.DecodeString(s)
	require.NoError(t, err)
	var b ot.Block
	require.NoError(t, b.SetBytes(raw))
	return b
}

// referenceHash is H(x, j) computed independently: SHA-256 over the
// concatenation label ‖ S ‖ j ‖ x with j as 8 little-endian bytes.
func referenceHash(t *testing.T, instance ot.Block, j uint64, x ot.Block) ot.Block {
	t.Helper()
	in := []byte("BRON-OT-MITCCR-")
	in = append(in, instance[:]...)
	in = binary.LittleEndian.AppendUint64(in, j)
	in = append(in, x[:]...)
	sum := sha256.Sum256(in)
	var out ot.Block
	copy(out[:], sum[:ot.BlockBytes])
	return out
}

func TestHashVectors(t *testing.T) {
	t.Parallel()
	vectors := []struct {
		instance, x string
		j           uint64
		expected    string
	}{
		{"00000000000000000000000000000000", "00000000000000000000000000000000", 0, "411475d838a65ba679bfd63eb7faa853"},
		{"00000000000000000000000000000000", "00000000000000000000000000000000", 1, "3dcde61aec0008b1d9d43f3ce6ec559b"},
		{"000102030405060708090a0b0c0d0e0f", "88888888888888880011223344556677", 0x0123456789abcdef, "d7434b2a05fa273ec9cb4f93720bf6bf"},
	}
	for _, v := range vectors {
		instance, x := blockFromHex(t, v.instance), blockFromHex(t, v.x)
		var out ot.Block
		ot.NewTCCRHash(&instance).Hash(&out, &x, v.j)
		require.Equal(t, blockFromHex(t, v.expected), out, "j = %d", v.j)
	}
}

func TestHashMatchesReference(t *testing.T) {
	t.Parallel()
	for range 64 {
		instance, x := randomBlock(t), randomBlock(t)
		var jRaw [8]byte
		_, err := crand.Read(jRaw[:])
		require.NoError(t, err)
		j := binary.LittleEndian.Uint64(jRaw[:])

		h := ot.NewTCCRHash(&instance)
		var out ot.Block
		h.Hash(&out, &x, j)
		require.Equal(t, referenceHash(t, instance, j, x), out)

		inPlace := x
		h.Hash(&inPlace, &inPlace, j)
		require.Equal(t, out, inPlace)
	}
}

func TestHashPair(t *testing.T) {
	t.Parallel()
	instance := randomBlock(t)
	x := [2]ot.Block{randomBlock(t), randomBlock(t)}
	h := ot.NewTCCRHash(&instance)
	var want [2]ot.Block
	h.Hash(&want[0], &x[0], 5)
	h.Hash(&want[1], &x[1], 5)

	var out [2]ot.Block
	h.HashPair(&out, &x, 5)
	require.Equal(t, want, out)

	// In place.
	inPlace := x
	h.HashPair(&inPlace, &inPlace, 5)
	require.Equal(t, want, inPlace)
}

func TestHashSeparatesTweaksAndInstances(t *testing.T) {
	t.Parallel()
	instance, other, x := randomBlock(t), randomBlock(t), randomBlock(t)
	h := ot.NewTCCRHash(&instance)
	var a, b, c, again ot.Block
	h.Hash(&a, &x, 7)
	h.Hash(&b, &x, 8)
	ot.NewTCCRHash(&other).Hash(&c, &x, 7)
	h.Hash(&again, &x, 7)
	require.NotEqual(t, a, b)
	require.NotEqual(t, a, c)
	require.Equal(t, a, again)
}
