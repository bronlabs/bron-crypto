// Package paillierrange implements the Lindell–Segev Paillier range argument
// ΠPaillierRange[τ,m]: a proof that a Paillier ciphertext encrypts a value in
// [0, 2^(τ·m)). The value is split into m digits of τ bits, each digit is
// committed with a Pedersen commitment on the curve, the consistency
// Σ-protocol of package consistency binds the Paillier ciphertext to those
// commitments over the integers, and the aggregated range proof of package
// aggrange shows that every digit lies in [0, 2^τ).
//
// The argument is not a Σ-protocol: it has 2(µ+1)+1 moves with
// µ = log2(τ·m) + 2, because the Σ-protocol runs in parallel with the
// multi-round range proof. It is exposed as an interactive Prover/Verifier
// pair with explicit rounds and as a non-interactive variant driven by a
// transcript.
//
// See README.md for details.
package paillierrange
