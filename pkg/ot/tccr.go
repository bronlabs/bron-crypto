package ot

import (
	"crypto/sha256"
	"encoding/binary"
)

// tccrLabel separates TCCRHash from every other use of SHA-256 in this
// repository. It is short enough for label ‖ S ‖ j ‖ x to fit one 64-byte
// compression block with its padding, so every hash costs one compression.
const tccrLabel = "BRON-OT-MITCCR-"

// TCCRHash is one instance of a multi-instance tweakable circular correlation
// robust (miTCCR) hash on blocks, the notion of Guo, Katz, Wang, Weng and Yu,
// "Better Concrete Security for Half-Gates Garbling (in the Multi-Instance
// Setting)" (CRYPTO 2020, eprint 2019/1168): the hash of OT extension,
// garbling and GGM-tree expansion that keeps its security across many
// independent instances. It is instantiated in the random-oracle model, the
// way the OT-extension papers model their hash,
//
//	H(x, j) = SHA-256(label ‖ S ‖ j ‖ x) truncated to a block,
//
// where the tweak is the pair (S, j): S the 128-bit identifier of the
// instance and j the 64-bit index within it, encoded little-endian.
//
// Security: let a distinguisher make p queries to the random oracle and q
// queries to the oracles O_u(w, j, b) = H_u(w ⊕ R_u, j) ⊕ b·R_u of any number
// of instances with independent secrets R_u of min-entropy ρ, never both
// (w, j, 0) and (w, j, 1), and let μ be the largest number of oracle queries
// that share one tweak (S, j) over all instances. Its advantage over a random
// function is at most μp/2^ρ + (μ−1)q/2^(ρ+1), the bound of GKWWY20 Appendix
// B, Theorem 6, for a random oracle: the first term is the probability that
// one of its p random-oracle queries lands on some w ⊕ R_u under a tweak that
// at most μ online queries share, the second that two online queries of
// different instances under one tweak collide on w ⊕ R_u = w' ⊕ R_u'. The
// offline work p is thus divided by the tweak multiplicity μ, which the
// protocols keep small by construction: 2 for the two hashes of one OT or
// one garbled gate (HashPair). Instances with different S share no tweak at
// all, so μ never grows with the number of instances and the second term
// vanishes; two uniform identifiers coincide with probability 2^-128. The OT
// extension's Δ is uniform, so ρ = 128.
//
// S is public. It must be uniform and fresh per instance, for example
// extracted from the session transcript, so that no party can make an
// instance it takes part in reuse the tweaks of another. The two parties of a
// protocol must use the same S.
//
// Constant time: the SHA-256 compression function has no data-dependent
// branch or memory access in any of Go's implementations, so the hash is
// constant time on every platform. It is one compression per hash, fast where
// the CPU has SHA-2 instructions (arm64, Intel since Ice Lake, AMD since Zen)
// and three to four times slower where it does not.
//
// The formal definition of miTCCR, the proof of the bound and the reasons for
// instantiating the notion from SHA-256 rather than from the AES construction
// of GKWWY20 are in the package README.
type TCCRHash struct {
	prefix [len(tccrLabel) + BlockBytes]byte
}

// NewTCCRHash fixes the identifier S of one instance (see TCCRHash).
func NewTCCRHash(instance Block) *TCCRHash {
	h := &TCCRHash{}
	copy(h.prefix[:], tccrLabel)
	copy(h.prefix[len(tccrLabel):], instance[:])
	return h
}

// Hash sets out to H(x, j). out may be x.
func (h *TCCRHash) Hash(out, x *Block, j uint64) {
	var in [len(h.prefix) + 8 + BlockBytes]byte
	copy(in[:], h.prefix[:])
	binary.LittleEndian.PutUint64(in[len(h.prefix):], j)
	copy(in[len(h.prefix)+8:], x[:])
	sum := sha256.Sum256(in[:])
	copy(out[:], sum[:BlockBytes])
}

// HashPair sets out[0] to H(x[0], j) and out[1] to H(x[1], j): the two
// hashes of one OT, on q_j and q_j ⊕ Δ, or of one garbled gate, which is the
// tweak multiplicity μ = 2 of the bound. out may be x.
func (h *TCCRHash) HashPair(out, x *[2]Block, j uint64) {
	h.Hash(&out[0], &x[0], j)
	h.Hash(&out[1], &x[1], j)
}
