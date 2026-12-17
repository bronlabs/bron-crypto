# Bulletproofs+ aggregated range proof for Pedersen commitments

This package implements the aggregated range proof of Chung, Han, Ju, Kim and
Seo (Bulletproofs+, Figure 3) in the form Lindell and Segev denote
$\Pi_{\mathsf{PedRange}[\tau,m]}$ (Appendix F of their paper, whose extraction
proof we follow). It proves that $m$ Pedersen commitments each open to a value
in $[0, 2^\tau)$ with one round of its own on top of the zero-knowledge
weighted inner product argument of package `wip`.

**Not a Σ-protocol.** The argument has $2(\log_2(\tau m) + 1) + 1$ moves:
its own commit-and-challenge round followed by the recursive `wip` argument.
It is exposed as `Prover`/`Verifier` with explicit rounds and as a
non-interactive variant over a transcript, like `wip`.

## Relation

Let $\mathbb{G}$ be a group of prime order $q > 2^\tau - 1$, let $n = \tau m$ be a
power of two, and let the `wip` key supply generators
$\mathbf{G}, \mathbf{H} \in \mathbb{G}^{n}$ and $g, h \in \mathbb{G}$. The relation is

$$
\mathcal{R}_{\mathsf{PedRange}[\tau,m]} = \left\{ \big(\mathbf{P};\ (\mathbf{x}, \boldsymbol{\gamma})\big) :
P_j = g^{x_j} h^{\gamma_j} \text{ and } x_j \in \{0, \ldots, 2^\tau - 1\} \text{ for } j \in [m] \right\}.
$$

`Parameters` are `wip` parameters of length $\tau m$ plus $\tau$ and $m$; the
values are committed under `pedersencom` key $(g, h)$, which `ExtractParameters`
makes the canonical generator and a hash-derived element (`DigitCommitmentKey`).
`Statement` holds the $m$ commitments, `Witness` holds $(\mathbf{x}, \boldsymbol{\gamma})$,
and `Commit` computes the statement for an honest witness.

## Protocol

With $\mathbf{d}_j = \mathbf{0}^{(j-1)\tau} \,\|\, (2^0, \ldots, 2^{\tau-1}) \,\|\, \mathbf{0}^{(m-j)\tau}$:

1. Prover writes $\mathbf{u} = \mathrm{binary}(x_1) \,\|\, \cdots \,\|\, \mathrm{binary}(x_m)$,
   $\mathbf{v} = \mathbf{u} - \mathbf{1}$, samples $\alpha \leftarrow \mathbb{Z}_q$ and sends
   $A = \mathrm{Com}(0 \,\|\, \mathbf{u} \,\|\, \mathbf{v};\ \alpha)$ under the `wip` key.
2. Verifier sends $y, z \leftarrow \mathbb{Z}_q^*$.
3. Both compute $\mathbf{d} = \sum_j z^{2j} \mathbf{d}_j$,
   $\delta = z\langle\mathbf{1}, \mathbf{y}^n\rangle - z\,y^{n+1}\langle\mathbf{1}, \mathbf{d}\rangle - z^2\langle\mathbf{1}, \mathbf{y}^n\rangle$ and

$$
\hat A = A \cdot \mathrm{Com}\big(\delta \,\|\, {-z}\mathbf{1} \,\|\, \mathbf{d} \circ \mathrm{rev}(\mathbf{y}^n) + z\mathbf{1};\ 0\big) \cdot \prod_j P_j^{\,y^{n+1} z^{2j}},
$$

   while the prover folds $\hat{\mathbf{u}} = \mathbf{u} - z\mathbf{1}$,
   $\hat{\mathbf{v}} = \mathbf{v} + \mathbf{d} \circ \mathrm{rev}(\mathbf{y}^n) + z\mathbf{1}$ and
   $\hat\alpha = \alpha + y^{n+1}\langle (z^2)^m, \boldsymbol{\gamma}\rangle$.
4. Both run `wip` on the instance $(\hat A, y)$; the prover uses the witness
   $(\hat{\mathbf{u}}, \hat{\mathbf{v}}, \hat\alpha)$.

The `wip` prover constructor checks that the folded witness opens $\hat A$, so a
bookkeeping error in step 3 is caught before any inner message is sent.

## API

* `ExtractParameters(tape, label, group, τ, m)` derives the `wip` key of length
  `τ·m`; `NewParameters(wipParams, τ, m)` wraps an existing one. `τ` must be
  below the bit length of the group order.
* Interactive: `Prover.Round1` returns $A$; `Verifier.Round1(A)` returns the
  challenge $(y, z)$; `Prover.Round2(challenge)` returns the first inner
  message; from there `Prover.RoundN`/`RoundFinal` and `Verifier.RoundN`/`Verify`
  forward the `wip` rounds.
* Non-interactive: `Prover.ProveNonInteractively(tape)` and
  `Verifier.VerifyNonInteractively(tape, proof)`. Both bind a domain separator,
  the parameters and the statement, absorb $A$, derive $(y, z)$ from the
  transcript, and then run the inner `wip` argument on the same transcript. A
  `Proof` is $A$ plus the `wip` proof.

Every received element is validated through its constructor (non-nil, in the
prime-order subgroup) and checked to belong to the parameters' group.

## Security

* Perfect completeness and perfect special honest-verifier zero knowledge
  (Lindell–Segev Theorem F.2, Claims F.3 and F.4).
* Statistical witness-extended emulation for extracting either a witness or a
  non-trivial discrete-logarithm relation among the $2n+2$ generators
  (Claim F.5). Lindell and Segev reprove this claim because the original
  extraction argument assumes an equality it does not establish; their proof
  uses a $(3n+3, 4m+1, 4, \ldots, 4, 5)$-transcript tree of depth
  $\log_2 n + 3$ and Lemma 9 of Segev's R1CS Bulletproofs paper.
* The non-interactive variant is the multi-round Fiat–Shamir transform
  (Attema, Fehr and Klooß); the Lindell–Segev arguments require
  $q > 2^{2\kappa_c - 1}$. `NewParameters` does not enforce that bound;
  `paillierrange.NewParameters` does, so a standalone user must choose the
  group accordingly.
* The mask $\alpha$ and the inner masks must come from a cryptographically
  secure source; zero knowledge depends on them.
* The honest-prover range and opening checks in `NewProver` and `Commit` are
  convenience checks; soundness rests on the verifier alone.

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Appendix F] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Appendix F.
<!-- paper: docs/papers/2020-735.pdf [Section 4.2, Figure 3] -->
* Chung, Han, Ju, Kim, Seo. [Bulletproofs+: Shorter Proofs for Privacy-Enhanced Distributed Ledger](https://eprint.iacr.org/2020/735), Section 4.2.
<!-- paper: docs/papers/2025-327_20250223_093140.pdf [Lemma 9] -->
* Segev. [Bulletproofs for R1CS: Bridging the Completeness-Soundness Gap and a ZK Extension](https://eprint.iacr.org/2025/327).
