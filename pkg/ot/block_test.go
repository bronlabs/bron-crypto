package ot_test

import (
	crand "crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

func randomBlock(t *testing.T) ot.Block {
	t.Helper()
	var b ot.Block
	_, err := crand.Read(b[:])
	require.NoError(t, err)
	return b
}

func TestBlockOps(t *testing.T) {
	t.Parallel()
	var zero ot.Block
	for range 256 {
		x, y := randomBlock(t), randomBlock(t)
		var xorExpected, andExpected, notExpected ot.Block
		for i := range ot.BlockBytes {
			xorExpected[i] = x[i] ^ y[i]
			andExpected[i] = x[i] & y[i]
			notExpected[i] = ^x[i]
		}

		var z ot.Block
		z.Xor(&x, &y)
		require.Equal(t, xorExpected, z)
		z.And(&x, &y)
		require.Equal(t, andExpected, z)
		z.Not(&x)
		require.Equal(t, notExpected, z)
		z.AndBit(&x, ct.Zero)
		require.Equal(t, zero, z)
		z.AndBit(&x, ct.One)
		require.Equal(t, x, z)
		z.Select(ct.Zero, &x, &y)
		require.Equal(t, x, z)
		z.Select(ct.One, &x, &y)
		require.Equal(t, y, z)
		// Only the lowest bit of a choice counts.
		z.AndBit(&x, 2)
		require.Equal(t, zero, z)
		z.AndBit(&x, 3)
		require.Equal(t, x, z)
		z.Select(2, &x, &y)
		require.Equal(t, x, z)
		z.Select(3, &x, &y)
		require.Equal(t, y, z)

		// The receiver may alias any operand.
		z = x
		z.Xor(&z, &y)
		require.Equal(t, xorExpected, z)
		z = y
		z.Xor(&x, &z)
		require.Equal(t, xorExpected, z)
		z = x
		z.Xor(&z, &z)
		require.Equal(t, zero, z)
		z = x
		z.And(&z, &y)
		require.Equal(t, andExpected, z)
		z = x
		z.And(&z, &z)
		require.Equal(t, x, z)
		z = x
		z.Not(&z)
		require.Equal(t, notExpected, z)
		z = x
		z.AndBit(&z, ct.One)
		require.Equal(t, x, z)
		z = x
		z.AndBit(&z, ct.Zero)
		require.Equal(t, zero, z)
		z = x
		z.Select(ct.One, &z, &y)
		require.Equal(t, y, z)
		z = x
		z.Select(ct.Zero, &z, &y)
		require.Equal(t, x, z)
		z = y
		z.Select(ct.One, &x, &z)
		require.Equal(t, y, z)
	}
}

func TestBlockEqual(t *testing.T) {
	t.Parallel()
	x := randomBlock(t)
	y := x
	require.Equal(t, ct.True, x.Equal(&y))
	require.Equal(t, ct.True, x.Equal(&x))
	for i := range ot.BlockBytes {
		for bit := range 8 {
			y = x
			y[i] ^= 1 << bit
			require.Equal(t, ct.False, x.Equal(&y), "byte %d bit %d", i, bit)
		}
	}
}

func TestBlockSetBytes(t *testing.T) {
	t.Parallel()
	x := randomBlock(t)
	var z ot.Block
	require.NoError(t, z.SetBytes(x[:]))
	require.Equal(t, x, z)

	for _, n := range []int{0, 1, ot.BlockBytes - 1, ot.BlockBytes + 1, 2 * ot.BlockBytes} {
		before := z
		err := z.SetBytes(make([]byte, n))
		require.ErrorIs(t, err, ot.ErrInvalidArgument, "length %d", n)
		require.Equal(t, before, z, "length %d must leave the block untouched", n)
	}
}

func TestBlockCBOR(t *testing.T) {
	t.Parallel()
	x := randomBlock(t)

	t.Run("round trip", func(t *testing.T) {
		t.Parallel()
		data, err := serde.MarshalCBOR(&x)
		require.NoError(t, err)
		require.Len(t, data, ot.BlockBytes+1, "a block encodes as a bare byte string")
		z, err := serde.UnmarshalCBOR[ot.Block](data)
		require.NoError(t, err)
		require.Equal(t, x, z)
	})

	t.Run("round trip inside a slice", func(t *testing.T) {
		t.Parallel()
		y := randomBlock(t)
		data, err := serde.MarshalCBOR([]ot.Block{x, y})
		require.NoError(t, err)
		z, err := serde.UnmarshalCBOR[[]ot.Block](data)
		require.NoError(t, err)
		require.Equal(t, []ot.Block{x, y}, z)
	})

	t.Run("wrong width", func(t *testing.T) {
		t.Parallel()
		for _, n := range []int{0, ot.BlockBytes - 1, ot.BlockBytes + 1} {
			data, err := serde.MarshalCBOR(make([]byte, n))
			require.NoError(t, err)
			_, err = serde.UnmarshalCBOR[ot.Block](data)
			require.ErrorIs(t, err, ot.ErrInvalidArgument, "width %d", n)

			data, err = serde.MarshalCBOR([][]byte{x[:], make([]byte, n)})
			require.NoError(t, err)
			_, err = serde.UnmarshalCBOR[[]ot.Block](data)
			require.ErrorIs(t, err, ot.ErrInvalidArgument, "width %d inside a slice", n)
		}
	})

	t.Run("not a byte string", func(t *testing.T) {
		t.Parallel()
		data, err := serde.MarshalCBOR("sixteen bytes!!!")
		require.NoError(t, err)
		_, err = serde.UnmarshalCBOR[ot.Block](data)
		require.ErrorIs(t, err, ot.ErrSerialisation)
		var z ot.Block
		require.ErrorIs(t, z.UnmarshalCBOR([]byte{0xff}), ot.ErrSerialisation)
	})
}
