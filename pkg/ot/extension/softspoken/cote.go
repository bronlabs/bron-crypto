// This file is the correlated OT with errors, F_COTe of KOS15 Figure 2, that
// the extension is built on: steps 1–4 of the Extend phase of KOS15 Figure 10,
// which are the OT extension of IKNP03 (Figure 1) in its correlated form. From
// κ base OTs run with the roles reversed, every Extend produces ℓ' correlated
// OTs where the sender holds rows q_j and a global correlation Δ and the
// receiver holds t_j = q_j ⊕ x_j·Δ for its choice bit x_j:
//
//	Receiver (base-OT sender: k_i⁰, k_i¹)        Sender (base-OT receiver: Δ_i, k_i^{Δ_i})
//	t_i⁰ = PRG(k_i⁰), t_i¹ = PRG(k_i¹)
//	u_i = t_i⁰ ⊕ t_i¹ ⊕ x        ---- u_1..u_κ ---->   t_i = PRG(k_i^{Δ_i})
//	keep t_i⁰                                           q_i = Δ_i·u_i ⊕ t_i = t_i⁰ ⊕ Δ_i·x
//	rows t_j of [t_1⁰ … t_κ⁰]                            rows q_j of [q_1 … q_κ], q_j = t_j ⊕ x_j·Δ
//
// On its own this step is only semi-honest: a malicious receiver can use a
// different choice vector in every column, the "errors", and, once the outputs
// are used, learn bits of Δ through selective failure. The consistency check
// of check.go bounds those errors and the hash of the randomisation step turns
// the rows into random OT outputs; neither is optional.
//
// Each base-OT seed keys one AES-CTR PRG (prg.go) for the life of the
// participant, the PRG expansion of IKNP03 Section 3 (the reduction of its
// Appendix B, Figure 3) that turns κ base OTs of κ-bit seeds into the ot^m_k
// the figure consumes;
// every Extend takes the next ℓ' bits of every stream, so successive
// extensions use disjoint output and both parties must run the same
// extensions in the same order. The κ × ℓ' bit matrix is transposed in 64 × 64
// blocks (transpose.go) into ℓ' rows of κ bits, which are the rows above.

package softspoken

import (
	"crypto/subtle"
	"encoding/binary"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// expandColumns is the receiver's part of the correlated extension for the ℓ'
// choice bits x: for every base OT i it expands both seeds into t_i⁰, t_i¹ of
// ℓ' bits and forms u_i = t_i⁰ ⊕ t_i¹ ⊕ x. It returns the kept columns t⁰,
// whose transposed rows are the receiver's outputs, and the columns u to send.
func (r *Receiver) expandColumns(x ot.Choices) (t0, u [][]byte, err error) {
	k := len(r.prgs)
	t0 = make([][]byte, k)
	u = make([][]byte, k)
	for i := range k {
		t0i := make([]byte, len(x))
		if err := r.prgs[i][0].read(t0i); err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot expand seed 0 of base OT %d", i)
		}
		t1i := make([]byte, len(x))
		if err := r.prgs[i][1].read(t1i); err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot expand seed 1 of base OT %d", i)
		}
		ui := make([]byte, len(x))
		subtle.XORBytes(ui, t0i, t1i)
		subtle.XORBytes(ui, ui, x)

		t0[i] = t0i
		u[i] = ui
	}
	return t0, u, nil
}

// correlateColumns is the sender's part of the correlated extension on the
// receiver's columns u, already validated to be κ columns of one common
// length that is a multiple of Kappa bits: for every base OT i it expands its
// chosen seed into t_i and forms q_i = Δ_i·u_i ⊕ t_i, which equals t_i⁰ ⊕ Δ_i·x.
func (s *Sender) correlateColumns(u [][]byte) ([][]byte, error) {
	k := len(s.prgs)
	q := make([][]byte, k)
	for i := range k {
		ti := make([]byte, len(u[i]))
		if err := s.prgs[i].read(ti); err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot expand seed of base OT %d", i)
		}
		// q_i = Δ_i·u_i ⊕ t_i, computed in place into the PRG buffer. The
		// choice bit enters only through the mask, so it selects no branch
		// and the timing does not depend on Δ. The loop walks the column
		// eight bytes at a time: AND and XOR act on every bit independently,
		// so the byte order of the word is immaterial as long as the load and
		// the store agree, and the little-endian accessors compile to a plain
		// 64-bit load and store on amd64, arm64 and riscv64 where big-endian
		// ones would add a byte swap.
		mask := -uint64((s.delta[i/8] >> (i % 8)) & 0b1)
		ui := u[i]
		for j := 0; j < len(ti); j += 8 {
			binary.LittleEndian.PutUint64(ti[j:], binary.LittleEndian.Uint64(ti[j:])^(binary.LittleEndian.Uint64(ui[j:])&mask))
		}
		q[i] = ti
	}
	return q, nil
}
