package ot_test

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

func TestSenderOutputCBOR(t *testing.T) {
	t.Parallel()
	pairs := make([][2]ot.Block, 8)
	for i := range pairs {
		pairs[i] = [2]ot.Block{randomBlock(t), randomBlock(t)}
	}
	output, err := ot.NewSenderOutput(pairs)
	require.NoError(t, err)

	t.Run("round trip", func(t *testing.T) {
		t.Parallel()
		data, err := serde.MarshalCBOR(output)
		require.NoError(t, err)
		decoded, err := serde.UnmarshalCBOR[ot.SenderOutput](data)
		require.NoError(t, err)
		require.Equal(t, pairs, decoded.Messages())
	})

	t.Run("rejects pairs of the wrong arity", func(t *testing.T) {
		t.Parallel()
		one := pairs[0][0]
		for _, pair := range [][][]byte{{one[:]}, {one[:], one[:], one[:]}} {
			wire := make([][][]byte, 8)
			for i := range wire {
				wire[i] = pair
			}
			data, err := cbor.Marshal(map[string]any{"messages": wire})
			require.NoError(t, err)
			_, err = serde.UnmarshalCBOR[ot.SenderOutput](data)
			require.ErrorIs(t, err, ot.ErrInvalidArgument, "pair of %d messages", len(pair))
		}
	})

	t.Run("rejects wrong widths and batch lengths", func(t *testing.T) {
		t.Parallel()
		short := pairs[0][0][:15]
		data, err := cbor.Marshal(map[string]any{"messages": [][][]byte{{short, short}}})
		require.NoError(t, err)
		_, err = serde.UnmarshalCBOR[ot.SenderOutput](data)
		require.ErrorIs(t, err, ot.ErrInvalidArgument)

		data, err = serde.MarshalCBOR(map[string]any{"messages": [][][]byte{{pairs[0][0][:], pairs[0][1][:]}}})
		require.NoError(t, err)
		_, err = serde.UnmarshalCBOR[ot.SenderOutput](data)
		require.ErrorIs(t, err, ot.ErrInvalidArgument, "a batch of 1 is not a multiple of 8")
	})
}
