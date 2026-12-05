# `dkls23`: Threshold ECDSA

This package implements the threshold ECDSA of
[DKLs23](https://eprint.iacr.org/2023/765), "Threshold ECDSA in Three Rounds",
Protocol 3.6, with the output checks of the refined protocol of
[Segev26](https://eprint.iacr.org/2026/929). It holds the types shared across the
protocol, the key share `Shard` (built from a base shard by `keygen`) and the
`PartialSignature` each signer outputs, and `Aggregate`, which turns partial signatures
into an ECDSA signature. The signing protocol lives in two subpackages, which differ in
the random VOLE of `mpc/rvole` they use for the multiplications:

- `signing_softspoken`: the rVOLE over the SoftSpokenOT extension on `ot/base/ecbbot`
  base OTs, both run inside the session; five rounds, two of them for the base OTs.
- `signing_bbot`: the rVOLE directly on `ot/base/ecbbot` base OTs without an
  extension; four rounds, at a higher cost since every rVOLE row is a public-key
  operation.

Every signing run takes its own `session.Context` from a fresh
[session setup](../../../session/README.md): the zero shares, the commitment key and
the gadget vectors are derived from it, which is DKLs23's $F_{Zero}$ with a
per-signature session identifier.

## Aggregation

Each signing runner returns the party's partial signature. Partial signatures are
exchanged at the application layer and combined by an `Aggregator`, keyed by the
identifier of the cosigner that produced them, in one of two modes, as in
`schnorr/lindell22/signing`:

- **Cosigning aggregator** (`NewCosigningAggregator(cosigner)`): the aggregator is
  also a participant of the signing session. It takes the quorum and the aggregated
  nonce point $R$ from the cosigner, which computed $R$ itself in its last round, and
  requires a partial signature from every party of the quorum. A partial signature
  carrying a different $R$ is an identifiable abort attributed to its sender. A missing
  one is a plain error, not an abort: that party may have aborted honestly on a
  pairwise failure with a third party (DKLs23, Protocol 3.6, step 9), so blaming it
  would let a corrupt party get an honest one excluded. Both
  `signing_softspoken.Cosigner` and `signing_bbot.Cosigner` can be passed once they
  have produced their partial signature.
- **Non-cosigning aggregator** (`NewAggregator(suite, publicKey)`): a third party
  without session state. It can only require that the partial signatures agree with
  each other on $R$ and reports disagreement as an abort that is not attributed. The
  variadic `Aggregate` function is the same aggregation for partial signatures without
  sender identifiers.

Both modes compute $s = (Σ_i w_i)(Σ_i u_i)^{-1}$ and perform the two output checks of
Segev26's refined protocol (Step 4) that DKLs23 lacks:

- **Nonce consistency (Step 4a).** Every partial signature must carry the same
  aggregated nonce point $R$. Without this check a computationally unbounded adversary
  can commit to a different $R_{1,j}$ towards each honest party and craft its shares so
  that honest parties output different valid signatures with different nonces
  (Segev26, Section 4), which no ideal signing functionality can simulate.
- **Sign consistency (Step 4c).** $(r_x, s)$ and $(r_x, −s)$ both pass ECDSA
  verification, but only one of them reconstructs $R$. The aggregator requires
  $R = s^{-1}H(m)·G + s^{-1}r_x·pk$, so a share that flips the sign is rejected rather
  than accepted as the valid signature on $−R$. It then normalises to low-s, the
  alternative Segev26 allow, which makes the output canonical, and verifies the
  signature under the public key (Step 4e).

## Identifiable aborts and exclusion

Each cosigner attributes to its counterparty a failed commitment opening, a failed
rVOLE or OT-extension consistency check and a failed check equation, with
`base.IdentifiableAbortPartyIDTag`; a failed public-key sum has no single culprit and
stays unattributed. The attribution is sound because every tagged check depends only
on the cosigner's own state and on messages the tagged party sent it, and the
commitments, openings and public-key shares travel over an echo-broadcast, so an
honest party never fails them.

An identifiable abort is not the end of the protocol's reaction. DKLs23 Protocol 3.6,
step 8, requires the party that detected the failure with $P_j$ to fail at the same
point in every concurrent signing session that involves $P_j$ and never to take part
in a future signing session with $P_j$. The rVOLE's consistency check lets a corrupt
$P_j$ learn a few bits of the other party's choice vector per attempt through
selective failure; the number of OTs $ξ$ absorbs that loss for one run, not for
repeated probing. The library has no view of other sessions, so this is the caller's
obligation: on an error carrying `base.IdentifiableAbortPartyIDTag`, abandon the
concurrent sessions that include the tagged party and exclude it from later ones.

## Issues addressed

- **Segev26's split-view and sign attacks** (Section 4): the two checks above.
- **The rVOLE issues**, raised by Asharov26, DoernerRoy26 and a report received in
  November 2026, are described in `mpc/rvole/README.md`. The report's second finding,
  that the rVOLE does not bind Alice's input, is covered at this layer: the check
  equations of Protocol 3.6, verified by both instantiations in their last round,
  $χ_{i,j}·R_j − Γ^u_{j,i} = d^u_{i,j}·G$ and $χ_{i,j}·pk_j − Γ^v_{j,i} = d^v_{i,j}·G$,
  bind Alice's rVOLE inputs to her nonce share $r_j$ and her key share $sk_j$.

## References
<!-- paper[DKLs23]: docs/papers/2023-765_20231214_215030.pdf [Protocol 3.6; Functionality 5.1; Protocol 5.2] -->
- [DKLs23] Jack Doerner, Yashvanth Kondi, Eysa Lee, abhi shelat, "Threshold ECDSA in
  Three Rounds", IEEE S&P 2024, [eprint 2023/765](https://eprint.iacr.org/2023/765):
  the signing protocol (Protocol 3.6) and the multiplication functionality it uses
  (Functionality 5.1, Protocol 5.2).
<!-- paper[Segev26]: docs/papers/2026_929_20260511.pdf [Section 3, the refined protocol; Section 4, the split-view and sign attacks] -->
- [Segev26] Gil Segev, "On the Statistical vs. Computational Security of the DKLs23
  Multiparty ECDSA Protocol", [eprint 2026/929](https://eprint.iacr.org/2026/929): the
  split-view attack showing DKLs23 is not statistically secure as claimed, and the
  refined protocol whose nonce-consistency and sign-consistency checks the
  aggregator implements.

Asharov26 and DoernerRoy26 are cited in `mpc/rvole/README.md`.
