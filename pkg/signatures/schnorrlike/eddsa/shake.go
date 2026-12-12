package eddsa

import (
	"crypto/sha3"
	"hash"
	"io"

	"github.com/bronlabs/errs-go/errs"
)

// shake256Hash adapts SHAKE256 with a fixed output length to hash.Hash, as
// required by schnorrlike.Variant.HashFunc. Ed448 uses SHAKE256(x, 114).
type shake256Hash struct {
	xof  *sha3.SHAKE
	size int
}

func newShake256Hash(size int) func() hash.Hash {
	return func() hash.Hash {
		return &shake256Hash{xof: sha3.NewSHAKE256(), size: size}
	}
}

// Write absorbs p.
func (h *shake256Hash) Write(p []byte) (int, error) {
	n, err := h.xof.Write(p)
	if err != nil {
		return n, errs.Wrap(err).WithMessage("cannot absorb input")
	}
	return n, nil
}

// Sum appends the first size bytes of output to b. The receiver's state is left
// untouched by squeezing a copy, so Sum may be called repeatedly.
func (h *shake256Hash) Sum(b []byte) []byte {
	state, err := h.xof.MarshalBinary()
	if err != nil {
		panic("this should never happen - cannot marshal SHAKE256 state")
	}
	squeezer := sha3.NewSHAKE256()
	if err := squeezer.UnmarshalBinary(state); err != nil {
		panic("this should never happen - cannot unmarshal SHAKE256 state")
	}
	out := make([]byte, h.size)
	_, _ = io.ReadFull(squeezer, out)
	return append(b, out...)
}

// Reset resets the XOF to its initial state.
func (h *shake256Hash) Reset() {
	h.xof.Reset()
}

// Size returns the fixed output length in bytes.
func (h *shake256Hash) Size() int {
	return h.size
}

// BlockSize returns the SHAKE256 rate in bytes.
func (h *shake256Hash) BlockSize() int {
	return h.xof.BlockSize()
}
