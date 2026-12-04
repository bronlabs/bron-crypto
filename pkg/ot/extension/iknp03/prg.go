package iknp03

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// PRG expands one base-OT seed into the rows of the IKNP matrix: AES-128 in
// counter mode keyed with the seed, the counter block starting at
// j ‖ i ‖ 0^56, the branch bit j and the little-endian base-OT index i in its
// first nine bytes, so that the two roles and different base OTs produce
// disjoint streams even from equal seeds, for up to 2^56 blocks each. It is a
// PRG under the PRP security of AES-128: by the PRP/PRF switching lemma a
// distinguisher that sees q blocks of output has advantage at most q²/2^129
// over a random string, plus its advantage against AES-128 as a PRP; with
// 2^40 blocks, 16 TiB per seed, the first term is 2^-49.
//
// The key is the seed as the base OT hands it out, which is what the proof
// needs: the one seed an honest party holds that the adversary does not know
// is uniform even under the endemic OT of mrr21, where a corrupt party may
// choose its own messages, because those are seeds it knows in any case and
// expands itself.
//
// One PRG lives for the whole life of its seed: every call to Read continues
// the stream, so successive extensions consume disjoint segments. Both parties
// must read the same amount from the PRG of a given seed in every extension,
// which the protocol guarantees by reading l/8 bytes per row. The seed is the
// AES key and must stay secret: whoever knows it reproduces the whole row.
// The expansion runs in constant time wherever Go's crypto/aes uses hardware
// AES (amd64 with AES-NI, arm64 with the cryptographic extension, s390x); on
// other platforms crypto/aes falls back to table lookups whose timing depends
// on the key. Not safe for concurrent use.
type PRG struct {
	stream cipher.Stream
}

// NewPRG keys a PRG with the seed of base OT i and branch j ∈ {0, 1}.
func NewPRG(seed ot.Block, i int, j byte) (*PRG, error) {
	if i < 0 {
		return nil, ot.ErrInvalidArgument.WithMessage("base OT index %d out of range", i)
	}
	if j > 1 {
		return nil, ot.ErrInvalidArgument.WithMessage("branch must be 0 or 1, got %d", j)
	}

	block, err := aes.NewCipher(seed[:])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot key the PRG")
	}
	var counter [aes.BlockSize]byte
	counter[0] = j
	binary.LittleEndian.PutUint64(counter[1:9], uint64(i))
	return &PRG{stream: cipher.NewCTR(block, counter[:])}, nil
}

// Read fills out with the next len(out) bytes of the stream.
func (prg *PRG) Read(out []byte) (int, error) {
	if prg == nil || prg.stream == nil {
		return 0, ot.ErrInvalidArgument.WithMessage("prg must be initialised")
	}
	clear(out)
	prg.stream.XORKeyStream(out, out)
	return len(out), nil
}
