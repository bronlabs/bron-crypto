package softspoken

import (
	"encoding/binary"

	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// transposeBlockBits is the granularity of the bit-matrix transposition.
const transposeBlockBits = 64

// transposeColumns takes the κ columns of ℓ' bits each, packed
// least-significant bit first, and returns the ℓ' rows of κ bits of the
// transposed matrix as blocks: bit i of row j is bit j of column i. There must
// be exactly κ = Kappa columns, ℓ' must be a multiple of transposeBlockBits
// and every column must have the same length; callers validate this. The work
// is done in 64×64-bit blocks with transpose64.
func transposeColumns(columns [][]byte) []ot.Block {
	k := len(columns)
	if k == 0 {
		return nil
	}
	l := len(columns[0]) * 8
	rows := make([]ot.Block, l)

	var block [transposeBlockBits]uint64
	for bi := range k / transposeBlockBits {
		for bj := range l / transposeBlockBits {
			for r := range transposeBlockBits {
				block[r] = binary.LittleEndian.Uint64(columns[bi*transposeBlockBits+r][bj*8:])
			}
			transpose64(block[:])
			for c := range transposeBlockBits {
				binary.LittleEndian.PutUint64(rows[bj*transposeBlockBits+c][bi*8:], block[c])
			}
		}
	}
	return rows
}

// transpose64 transposes a 64×64 bit matrix in place, block[r] holding row r
// with column c at bit c, by swapping off-diagonal sub-blocks at every scale
// (Chou, "McBits Revisited", CHES 2017, eprint 2017/793, Figure 2).
func transpose64(block []uint64) {
	masks := [6]uint64{
		0x5555555555555555,
		0x3333333333333333,
		0x0f0f0f0f0f0f0f0f,
		0x00ff00ff00ff00ff,
		0x0000ffff0000ffff,
		0x00000000ffffffff,
	}

	for stage := range 6 {
		step := 1 << stage
		mask := masks[stage]
		shift := uint(step)
		for base := 0; base < 64; base += 2 * step {
			for i := range step {
				a := block[base+i]
				b := block[base+i+step]
				block[base+i] = (a & mask) | ((b & mask) << shift)
				block[base+i+step] = ((a >> shift) & mask) | (b & ^mask)
			}
		}
	}
}
