// Package paillierecdsa implements the Lindell–Segev argument ΠPaillierECDSA:
// the proof that P2's last signing message in Lindell's two-party ECDSA, the
// Paillier ciphertext c of the partial signature, was formed correctly from
// P1's encrypted key share c_key, the nonce point R2, the public share Q2,
// the message digest m' and the signature value r. With this proof P1 can
// reject a malformed c before decrypting it, which removes the need for a
// global abort.
//
// It is a Σ-protocol. Three moves, public coin, with a simulator and
// 2-special soundness for the promise relation of the paper, in which a
// cheating prover may use witnesses up to κs+κc+1 bits beyond the honest
// ranges, possibly negative, or else reveal a factor of N. It implements
// sigma.Protocol and is meant to be compiled with Fiat–Shamir, as the paper
// prescribes. The witnesses w1, w2, w3 are committed with the ring-Pedersen
// integer commitments of package intcom under parameters that P1, the
// verifier, generates and proves with package prm.
//
// See README.md for details.
package paillierecdsa
