package ot

import (
	"encoding/binary"

	"github.com/fxamacker/cbor/v2"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
)

const (
	// BlockBytes is the width of a Block in bytes.
	BlockBytes = 16
	// BlockBits is the width of a Block in bits: the message length K of every
	// OT of this package and the number κ of base OTs of its extensions.
	BlockBits = BlockBytes * 8
)

var (
	_ ct.Equatable[*Block]               = (*Block)(nil)
	_ ct.ConditionallySelectable[*Block] = (*Block)(nil)
	_ cbor.Marshaler                     = (*Block)(nil)
	_ cbor.Unmarshaler                   = (*Block)(nil)
)

// Block is a 128-bit OT message: a base-OT seed, a row of an extension, the
// correlation Δ or a random-OT output. Bit i of a Block is bit i%8 of byte
// i/8, least-significant bit first, the convention of Choices, so that a Δ
// built from κ choice bits reads back bit by bit.
//
// The operations write their result into the receiver, which may be the same
// block as any operand: b.Xor(b, rhs) is b ⊕= rhs. Blocks hold secrets, so
// every method runs in time independent of the contents of its operands and
// of the choice bit: the operations are on two 64-bit words, with no
// data-dependent branch or memory access, and a choice selects through a mask.
type Block [BlockBytes]byte

// Xor sets b to lhs ⊕ rhs.
func (b *Block) Xor(lhs, rhs *Block) {
	llo, lhi := lhs.words()
	rlo, rhi := rhs.words()
	b.setWords(llo^rlo, lhi^rhi)
}

// And sets b to the bitwise AND of lhs and rhs.
func (b *Block) And(lhs, rhs *Block) {
	llo, lhi := lhs.words()
	rlo, rhi := rhs.words()
	b.setWords(llo&rlo, lhi&rhi)
}

// AndBit sets b to bit·x: x itself if bit is 1 and the zero block if it is 0.
// Only the lowest bit of bit is used.
func (b *Block) AndBit(x *Block, bit ct.Choice) {
	mask := -uint64(bit & ct.One)
	lo, hi := x.words()
	b.setWords(lo&mask, hi&mask)
}

// Not sets b to the bitwise complement of x.
func (b *Block) Not(x *Block) {
	lo, hi := x.words()
	b.setWords(^lo, ^hi)
}

// Select sets b to x0 if choice is 0 and to x1 if choice is 1. Only the
// lowest bit of choice is used.
func (b *Block) Select(choice ct.Choice, x0, x1 *Block) {
	mask := -uint64(choice & ct.One)
	lo0, hi0 := x0.words()
	lo1, hi1 := x1.words()
	b.setWords(lo0^((lo0^lo1)&mask), hi0^((hi0^hi1)&mask))
}

// Equal returns 1 if b and rhs hold the same bits and 0 otherwise.
func (b *Block) Equal(rhs *Block) ct.Bool {
	lo, hi := b.words()
	rlo, rhi := rhs.words()
	return ct.IsZero((lo ^ rlo) | (hi ^ rhi))
}

// SetBytes sets b to the BlockBytes bytes of data, rejecting any other
// length. It is the width check of the deserialisation boundary: the CBOR
// decoder pads or truncates byte strings into fixed-size arrays silently, so
// wire data is decoded into a slice and converted here.
func (b *Block) SetBytes(data []byte) error {
	if len(data) != BlockBytes {
		return ErrInvalidArgument.WithMessage("block holds %d bits, expected %d", len(data)*8, BlockBits)
	}
	copy(b[:], data)
	return nil
}

// MarshalCBOR encodes the block as a CBOR byte string of BlockBytes bytes.
func (b *Block) MarshalCBOR() ([]byte, error) {
	out, err := serde.MarshalCBOR(b[:])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal block")
	}
	return out, nil
}

// UnmarshalCBOR decodes a CBOR byte string into the block, rejecting any
// width other than BlockBytes through SetBytes. This is a deserialisation
// trust boundary.
func (b *Block) UnmarshalCBOR(data []byte) error {
	raw, err := serde.UnmarshalCBOR[[]byte](data)
	if err != nil {
		return errs.Join(ErrSerialisation, errs.Wrap(err)).WithMessage("failed to unmarshal block")
	}
	if err := b.SetBytes(raw); err != nil {
		return errs.Wrap(err).WithMessage("invalid block in unmarshalled data")
	}
	return nil
}

// words returns the two 64-bit words of the block, least-significant first.
func (b *Block) words() (lo, hi uint64) {
	return binary.LittleEndian.Uint64(b[:8]), binary.LittleEndian.Uint64(b[8:])
}

// setWords sets the block from its two 64-bit words, least-significant first.
func (b *Block) setWords(lo, hi uint64) {
	binary.LittleEndian.PutUint64(b[:8], lo)
	binary.LittleEndian.PutUint64(b[8:], hi)
}
