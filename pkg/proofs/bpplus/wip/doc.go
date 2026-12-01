// Package wip implements the Bulletproofs+ zero-knowledge weighted inner
// product argument (zk-WIP) of Chung, Han, Ju, Kim and Seo, the recursive
// building block underneath the aggregated range proof used by the
// Lindell–Segev Paillier range and PDL arguments.
//
// The argument has 2·log2(n)+1 moves and therefore does not fit the three-move
// sigma.Protocol interface. It is exposed as an interactive Prover/Verifier
// pair with explicit rounds and as a non-interactive variant that derives every
// challenge from a transcript (multi-round Fiat–Shamir).
//
// See README.md for details.
package wip
