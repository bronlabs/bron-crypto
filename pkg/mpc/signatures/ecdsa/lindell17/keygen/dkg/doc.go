// Package dkg implements Lindell17 auxiliary-information distributed key
// generation for MSP-based ECDSA base shards, with the key-generation proofs
// of Lindell and Segev: every participant broadcasts, once, a Paillier public
// key with its GRSB19 validity proof and, for every component of its raw MSP
// share, a Paillier encryption of the component with the Lindell–Segev PDL
// proof that it encrypts the discrete logarithm of the public share
// component. Every proof is non-interactive, so the protocol is a single
// broadcast round followed by local verification. It runs over the complete
// shareholder set and retains auxiliary material only for qualified
// two-party quorums.
//
// See README.md for details, including why one broadcast suffices.
package dkg
