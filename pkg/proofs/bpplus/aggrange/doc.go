// Package aggrange implements the Bulletproofs+ aggregated range proof for
// Pedersen commitments (Chung, Han, Ju, Kim and Seo, Figure 3), in the form
// Lindell and Segev denote ΠPedRange[τ,m]: it proves that each of m Pedersen
// commitments opens to a value in [0, 2^τ) by reducing, in one round, to the
// zero-knowledge weighted inner product argument of package wip.
//
// Like wip, it is not a Σ-protocol (2·(log2(τ·m)+1)+1 moves) and is exposed
// as an interactive Prover/Verifier pair with explicit rounds and as a
// non-interactive variant driven by a transcript.
//
// See README.md for details.
package aggrange
