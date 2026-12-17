// Package softspoken implements the random OT extension of Figure 10 of
// Keller, Orsini and Scholl, "Actively Secure OT Extension with Optimal
// Overhead" (CRYPTO 2015, eprint 2015/546, revised 2022), the simple
// instantiation of Roy's SoftSpokenOT that fixes the original KOS15 consistency
// check. One Extend call turns κ = 128 base OTs with 128-bit seeds into ℓ
// random OTs with 128-bit messages and random receiver choice bits, in one
// message from the receiver to the sender:
//
//   - the correlated extension of IKNP03 (Ishai, Kilian, Nissim, Petrank,
//     "Extending Oblivious Transfers Efficiently", CRYPTO 2003, Figure 1),
//     the semi-honest F_COTe of KOS15 Figure 2: every base-OT seed keys an
//     AES-CTR PRG, the receiver sends the masked columns u_i = t_i⁰ ⊕ t_i¹ ⊕ x
//     and the sender forms q_i = Δ_i·u_i ⊕ t_i, so that after transposition
//     the rows satisfy q_j = t_j ⊕ x_j·Δ; see cote.go;
//   - a consistency check over F_{2^σ}: the receiver extends ℓ + σ OTs with
//     random choice bits, the challenge χ ∈ F_{2^σ}^m is derived from the
//     transcript after the columns are bound to it, the receiver answers with
//     the masked universal-hash values x̄, t̄¹..t̄^κ, and the sender verifies
//     q̄ⁱ = t̄ⁱ + Δ_i·x̄ for every i, which bounds a malicious receiver's errors
//     as in SoftSpokenOT (Roy, CRYPTO 2022, Fig. 9) with k_C = 1, up to the
//     selective-failure leakage of that check: a lie in a column passes only
//     by guessing Δ_i, so k lies pass with probability 2^-k and reveal k bits
//     of Δ, which the failed latch limits to one attempt per Δ. Deriving χ by
//     Fiat–Shamir, with the statistical parameter raised to the computational
//     one, is the one-message SoftSpokenOT of DKLs23 (eprint 2023/765,
//     Section 5.1); see check.go;
//   - the randomisation step: the ℓ correlated rows are hashed with
//     ot.TCCRHash, the random oracle of DKLs23 Section 5.1, with its instance
//     identifier extracted from the transcript after the columns and the
//     responses are bound to it and the OT index as the tweak, giving the
//     random OT outputs v_{0,j} = H(q_j, j), v_{1,j} = H(q_j ⊕ Δ, j) for the
//     sender and v_{x_j,j} = H(t_j, j) for the receiver.
//
// The protocol is fixed to κ = 128: 128 base OTs with 128-bit seeds, 128-bit
// rows and Δ, and 128-bit output messages (ot.Block). Chosen sender messages
// are obtained by the derandomisation of KOS15 Figure 9 and chosen choice bits
// by the receiver's extra bit per OT (MR19, Section 3), both outside this
// package.
//
// See README.md for details.
package softspoken
