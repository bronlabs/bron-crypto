// Package pailliern implements the proof of Goldberg, Reyzin, Sagga and
// Baldimtsi that a Paillier modulus N satisfies gcd(N, φ(N)) = 1 (GRSB19,
// Section 3.2, the protocol they call P_paillier-N). This is the Paillier-key
// validity proof that Lindell's two-party ECDSA requires from the key owner
// and that the Lindell–Segev Paillier range and PDL arguments assume of N.
//
// It is not a Σ-protocol. The verifier moves first with m random units
// ρ_i ∈ Z_N^* and the prover answers with their N-th roots σ_i; there is no
// prover commitment, and the honest-verifier simulator picks σ_i first and
// sets ρ_i = σ_i^N, so no simulator for a given challenge exists. Nor is
// it special-sound: it proves membership of N in a language, not knowledge
// of the factorisation, and transcripts for different challenges yield no
// witness. The package therefore exposes Prover/Verifier with explicit
// rounds and a
// non-interactive variant over a transcript in which the ρ_i are derived
// from the random oracle by rejection sampling, as the paper prescribes
// for 2-message public-coin protocols whose challenge space has easy
// membership testing.
//
// The proof is honest-verifier zero knowledge only: the N-th root of a
// Paillier ciphertext reduced modulo N is its nonce, so the interactive
// prover answers a dishonest verifier with decryptions. The protocols in
// this repository use only the non-interactive variant.
//
// See README.md for details.
package pailliern
