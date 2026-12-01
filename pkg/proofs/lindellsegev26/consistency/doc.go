// Package consistency implements the Σ-protocol at the core of the
// Lindell–Segev Paillier range argument ΠPaillierRange[τ,m]: a proof that a
// Paillier ciphertext c under N and m Pedersen commitments P_j on an elliptic
// curve are consistent, i.e. c encrypts Σ_j x_j·2^(τ·j) where P_j commits to
// x_j, with the x_j bounded over the integers.
//
// The protocol runs t = ⌈κc/ℓ⌉ parallel repetitions with ℓ-bit challenges so
// that challenge differences are invertible modulo any N without prime
// factors below 2^ℓ. It is exposed as a sigma.Protocol and can be run
// interactively through sigma.Prover/sigma.Verifier or compiled with the
// Fiat–Shamir compiler. It is a genuine Σ-protocol, but what it proves on
// its own is only that the committed digits and the plaintext are the same
// small rationals; package paillierrange composes it with the aggregated
// range proof of package aggrange, which makes them integers in [0, 2^τ).
//
// See README.md for details.
package consistency
