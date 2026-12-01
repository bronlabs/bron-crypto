// Package pdl implements the Lindell–Segev PDL argument ΠPDL[τ,m]: a proof
// that a Paillier ciphertext c_key under N encrypts the discrete logarithm
// x1 of a curve point Q1 = x1·G, with x1 ∈ [0, 2^(τ·m)). It is the
// key-generation proof of Lindell's two-party ECDSA.
//
// The argument is not a Σ-protocol. It has 2(µ+2)+1 moves with
// µ = log2(τ·m) + 2: a three-move Schnorr-like link run "inside" the
// Paillier encryption, followed by the Paillier range argument of package
// paillierrange on (N, c_key). The link is kept internal to the package and
// is not exposed as a sigma.Protocol: on its own it is not a sound proof of
// the PDL relation, because its extractor needs the plaintext bound that only
// the range argument provides. Prover and Verifier run the full argument,
// interactively with explicit rounds or non-interactively over a transcript
// (Fiat–Shamir, as the paper prescribes for this argument).
//
// See README.md for details.
package pdl
