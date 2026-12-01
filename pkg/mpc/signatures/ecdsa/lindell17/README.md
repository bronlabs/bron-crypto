# lindell17

This package implements two-party Lindell17 threshold ECDSA from [Lin17][1].
Long-term key shares use the repository's MSP-based Feldman representation,
which is an adaptation of the protocol in the paper.

The DKG path proves bounded Paillier encryptions of every raw MSP share
component with the key-generation proofs of Lindell and Segev
([LS26][3]): the GRSB19 Paillier-key validity proof and the non-interactive
PDL argument, in a single broadcast round. The trusted-dealer path encrypts
the same components without those proofs and therefore relies on the dealer
being trusted. Both paths store the encrypted vectors only for qualified
two-shareholder peers.

Signing converts the selected quorum to additive sharing with the MSP
reconstruction coefficients, following the approach used by the repository's
[DKLS23][2] implementation; this adapts Lindell17 to the repository's sharing
model and is not a step in the paper's original two-party formulation. The
secondary's encrypted partial signature is accompanied by the Lindell–Segev
proof that it is well formed, which the primary verifies before decrypting,
so no global abort is needed (see the [signing documentation](./signing/)).
The integer-commitment parameters that proof needs are generated and proven
by every party in the DKG and stored in the shard.

Only qualified two-shareholder quorums receive Lindell17 auxiliary material. A
general monotone access structure may therefore contain shareholders or larger
qualified sets that cannot run this two-party signing protocol.

## Operational requirements

- Signing requires exactly two authorized shareholders and accepts only the
  Fischlin or Randomised Fischlin non-interactive compiler for the
  discrete-log proofs of knowledge, which need straight-line extraction. The
  partial-signature proof is always compiled with Fiat–Shamir, as the paper
  prescribes. Both parties must select the same compiler.
- Production DKG and trusted-dealer setup require Paillier moduli of at least
  3072 bits (`base.IFCKeyLength`). DKG's `DefaultPaillierKeyLen` selects this
  value. All DKG participants must agree on the key length.
- Every caller-provided `io.Reader` must be a cryptographically secure random
  source.
- Callers are responsible for session orchestration, authenticated channels,
  and handling aborts; this package does not provide fairness or guaranteed
  output.

See the [signing documentation](./signing/) for the Paillier no-wrap bounds that
depend on the curve order and the number of MSP components.

## Security and audit scope

The MSP storage and signing-time conversion described above are repository
adaptations and are not covered directly by the security statement for the
paper's original key-sharing formulation; the deviations from [LS26][3] are
listed in the signing and DKG documentation. The January 2026 Trail of
Bits report in the repository's [`audits`](../../../../../audits/) directory
reviewed an earlier Lindell17 implementation and recommended additional review
once the Lindell17 and Paillier implementations were stable. The current MSP
adaptation postdates the reviewed version and should be treated as a post-audit
delta.

## Reference

<!-- paper: docs/papers/2017-552_20250327_155133.pdf [Section 3, Protocols 3.1 and 3.2] -->
* Lindell. [Fast Secure Two-Party ECDSA Signing][1], Section 3, Protocols 3.1
  and 3.2.
<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Sections 2 and 3; Appendices B, C and D] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA][3], Sections 2 and 3,
  Appendices B, C and D.

[1]: <https://eprint.iacr.org/2017/552>
[2]: <https://eprint.iacr.org/2023/765>
[3]: <https://eprint.iacr.org/2026/3028>
