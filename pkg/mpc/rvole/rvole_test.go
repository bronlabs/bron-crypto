package rvole_test

import (
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/mpc/rvole"
)

func TestOTCount(t *testing.T) {
	t.Parallel()

	xi := rvole.OTCount(256)
	require.Equal(t, 512, xi, "DoernerRoy26 recommend 454 for µ = 256, s = 80; rounded up to the OT granularity")
	require.Zero(t, xi%rvole.OTGranularity)
	require.GreaterOrEqual(t, rvole.OTCount(128), 128+160+79)
	require.Zero(t, rvole.OTCount(521)%rvole.OTGranularity)
}

func TestExpandRow(t *testing.T) {
	t.Parallel()

	field := k256.NewScalarField()
	prng := pcg.NewRandomised()
	sid := make([]byte, 32)
	_, err := io.ReadFull(prng, sid)
	require.NoError(t, err)
	key := make([]byte, 32)
	_, err = io.ReadFull(prng, key)
	require.NoError(t, err)

	row, err := rvole.ExpandRow(field, sid, key, 18)
	require.NoError(t, err)
	require.Len(t, row, 18)
	again, err := rvole.ExpandRow(field, sid, key, 18)
	require.NoError(t, err)
	for i := range row {
		require.True(t, row[i].Equal(again[i]), "expansion must be deterministic")
	}

	other := make([]byte, 32)
	_, err = io.ReadFull(prng, other)
	require.NoError(t, err)
	otherRow, err := rvole.ExpandRow(field, sid, other, 18)
	require.NoError(t, err)
	for i := range row {
		require.False(t, row[i].Equal(otherRow[i]), "different keys must give different rows")
	}

	otherSession, err := rvole.ExpandRow(field, other, key, 18)
	require.NoError(t, err)
	for i := range row {
		require.False(t, row[i].Equal(otherSession[i]), "the same key must give different rows in different sessions")
	}
	// The session identifier and the key do not run into each other.
	shifted, err := rvole.ExpandRow(field, sid[:31], append([]byte{sid[31]}, key...), 18)
	require.NoError(t, err)
	for i := range row {
		require.False(t, row[i].Equal(shifted[i]), "the split between session identifier and key must matter")
	}

	_, err = rvole.ExpandRow(field, nil, key, 1)
	require.ErrorIs(t, err, rvole.ErrInvalidArgument)
	_, err = rvole.ExpandRow(field, sid, key[:15], 1)
	require.ErrorIs(t, err, rvole.ErrInvalidArgument)
	_, err = rvole.ExpandRow(field, sid, key, 0)
	require.ErrorIs(t, err, rvole.ErrInvalidArgument)
}

func TestDeriveGadget(t *testing.T) {
	t.Parallel()

	field := k256.NewScalarField()
	sid := make([]byte, 32)
	_, err := io.ReadFull(pcg.NewRandomised(), sid)
	require.NoError(t, err)

	g, err := rvole.DeriveGadget(field, sid, 1, 2, 2, 512)
	require.NoError(t, err)
	require.Len(t, g, 512)
	same, err := rvole.DeriveGadget(field, sid, 1, 2, 2, 512)
	require.NoError(t, err)
	for j := range g {
		require.True(t, g[j].Equal(same[j]), "the gadget is a function of (sid, roles, l, xi)")
	}

	swapped, err := rvole.DeriveGadget(field, sid, 2, 1, 2, 512)
	require.NoError(t, err)
	require.False(t, g[0].Equal(swapped[0]), "the two directions of a pair get different gadgets")
	otherL, err := rvole.DeriveGadget(field, sid, 1, 2, 3, 512)
	require.NoError(t, err)
	require.False(t, g[0].Equal(otherL[0]))

	_, err = rvole.DeriveGadget(field, nil, 1, 2, 2, 512)
	require.ErrorIs(t, err, rvole.ErrInvalidArgument)
}
