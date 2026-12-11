package softspoken

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// prg expands one base-OT seed into the columns of the IKNP matrix: AES-128
// in counter mode keyed with the seed, the counter block starting at
// j ‖ i ‖ 0^56, the branch bit j and the little-endian base-OT index i in its
// first nine bytes, so that the two branches and different base OTs produce
// disjoint streams even from equal seeds, for up to 2^56 blocks each: the
// stream counter lives in the last seven bytes, which crypto/cipher
// increments big-endian, so it only carries into the index byte after 2^56
// blocks. The starting counter is public and fixed by (i, j); a PRG needs no
// unpredictable IV, only that no two streams under the same key share a
// counter block, which the disjoint starting points give. It is a PRG under
// the PRP security of AES-128: by the PRP/PRF switching lemma a distinguisher
// that sees q blocks of output has advantage at most q²/2^129 over a random
// string, plus its advantage against AES-128 as a PRP; with 2^40 blocks,
// 16 TiB per seed, the first term is 2^-49.
//
// The key is the seed as the base OT hands it out, which is what the proof
// needs: the one seed an honest party holds that the adversary does not know
// is uniform even under the endemic OT of mrr21, where a corrupt party may
// choose its own messages, because those are seeds it knows in any case and
// expands itself. The same (seed, i, j) must give the same stream on both
// sides, which is why the counter depends on nothing else.
//
// One prg lives for the whole life of its seed: every call to read continues
// the stream, so successive extensions consume disjoint segments. Both parties
// must read the same amount from the prg of a given seed in every extension,
// which the protocol guarantees by reading ℓ'/8 bytes per column. The seed is
// the AES key and must stay secret: whoever knows it reproduces the whole
// column. The expansion runs in constant time wherever Go's crypto/aes uses
// hardware AES (amd64 with AES-NI, arm64 with the cryptographic extension,
// s390x); on other platforms crypto/aes falls back to table lookups whose
// timing depends on the key. Not safe for concurrent use.
type prg struct {
	stream cipher.Stream
}

// newPRG keys a prg with the seed of base OT i and branch j ∈ {0, 1}.
func newPRG(seed ot.Block, i int, j byte) (*prg, error) {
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
	return &prg{stream: cipher.NewCTR(block, counter[:])}, nil
}

// read fills out with the next len(out) bytes of the stream.
func (p *prg) read(out []byte) error {
	if p == nil || p.stream == nil {
		return ot.ErrInvalidArgument.WithMessage("prg must be initialised")
	}
	clear(out)
	p.stream.XORKeyStream(out, out)
	return nil
}
