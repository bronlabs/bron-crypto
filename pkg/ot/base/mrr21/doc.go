// Package mrr21 implements the batched endemic 1-out-of-2 Oblivious Transfer
// of McQuoid, Rosulek and Roy, "Batching Base Oblivious Transfers" (ASIACRYPT
// 2021, eprint 2021/682), Figure 3 in its one-flow form: a tagged
// Diffie–Hellman key agreement whose receiver messages go through the
// Masny–Rindal programmable-once public function of Figure 6, so that a batch
// of L OTs with 128-bit messages takes a single round trip.
//
// See README.md for details.
package mrr21
