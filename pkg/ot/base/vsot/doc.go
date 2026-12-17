// Package vsot implements the Verified Simplest OT of Doerner, Kondi, Lee and
// shelat, "Secure Two-party Threshold ECDSA from ECDSA Assumptions" (IEEE S&P
// 2018, eprint 2018/499), Protocol 7: the Simplest OT of Chou and Orlandi
// (LATINCRYPT 2015, eprint 2015/267) run for a batch of L choice bits with
// 128-bit messages, followed by a hash-commitment exchange that verifies both
// parties' outputs, in six rounds. Against malicious parties it realises the
// random OT with selective failure of DKLs18 (Functionality 5, Theorem D.1):
// a corrupt sender may guess a choice bit once per batch, at the price of an
// identifiable abort when the guess is wrong, which is the leakage the OT
// extension built on top tolerates.
//
// See README.md for details.
package vsot
