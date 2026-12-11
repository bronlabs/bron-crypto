# Bulletproofs+ zero-knowledge weighted inner product argument (zk-WIP)

This package implements the zero-knowledge weighted inner product argument of
Chung, Han, Ju, Kim and Seo (Bulletproofs+, Figure 1), which Lindell and Segev
denote $\Pi_{\mathsf{wmIP}}$ and use as the innermost building block of their
aggregated Pedersen range proof, Paillier range argument and PDL argument.

**Not a Σ-protocol.** The argument is recursive and has $2\log_2 n + 1$
moves, one challenge per halving plus the base round, so it is not a
`sigma.Protocol`. It is exposed as an interactive `Prover`/`Verifier` pair with
explicit rounds and as a non-interactive variant whose challenges are derived
from a transcript. Every group element the protocol manipulates is a vector
Pedersen commitment from `pkg/commitments/vecpedersencom`.

## Relation

Let $\mathbb{G}$ be a group of prime order $q$ with generators
$\mathbf{G}, \mathbf{H} \in \mathbb{G}^n$ and $g, h \in \mathbb{G}$, where $n = 2^k$,
and let $y \in \mathbb{Z}_q^*$. The weighted inner product is
$\mathbf{a} \odot_y \mathbf{b} = \sum_{i=1}^{n} a_i\, y^i\, b_i$. The relation is

$$
\mathcal{R}_{\mathsf{wmIP}} = \left\{ \big((\mathbf{G}, \mathbf{H}, g, h, P, y);\ (\mathbf{a}, \mathbf{b}, \alpha)\big) :
P = \mathbf{G}^{\mathbf{a}} \mathbf{H}^{\mathbf{b}} g^{\mathbf{a} \odot_y \mathbf{b}} h^{\alpha} \right\}.
$$

In commitment terms, $P$ is the vector Pedersen commitment to
$(\mathbf{a} \odot_y \mathbf{b} \,\|\, \mathbf{a} \,\|\, \mathbf{b})$ with blinding $\alpha$ under the
key with message generators $(g, \mathbf{G}, \mathbf{H})$ and blinding generator $h$.

`Parameters` wraps that key (`2n+1` message generators laid out as
$(g, G_1, \ldots, G_n, H_1, \ldots, H_n)$), `Statement` holds $(P, y)$ with $P$ a
`vecpedersencom.Commitment`, and `Witness` holds $(\mathbf{a}, \mathbf{b}, \alpha)$.
`Commit` computes $P$ for an honest witness. Because $g$ is the key's first
generator, `ExtractParameters` makes it the group's canonical generator, which
is the generator the aggregated range proof's digit commitments will use.

## Protocol

Reduction round, while $n > 1$ with $\hat n = n/2$ and halves indexed 1 and 2:

* Prover samples $d_L, d_R \leftarrow \mathbb{Z}_q$ and sends two commitments
  under the current key $(g, \mathbf{G}, \mathbf{H}; h)$, with zeros in the halves
  each cross term does not use:

$$
L = \mathrm{Com}\big(\mathbf{a}_1 \odot_y \mathbf{b}_2 \,\|\, \mathbf{0} \,\|\, y^{-\hat n}\mathbf{a}_1 \,\|\, \mathbf{b}_2 \,\|\, \mathbf{0};\ d_L\big),
\qquad
R = \mathrm{Com}\big((y^{\hat n}\mathbf{a}_2) \odot_y \mathbf{b}_1 \,\|\, y^{\hat n}\mathbf{a}_2 \,\|\, \mathbf{0} \,\|\, \mathbf{0} \,\|\, \mathbf{b}_1;\ d_R\big).
$$

* Verifier sends $e \leftarrow \mathbb{Z}_q^*$.
* Both parties fold the key with `CommitmentKey.Fold`, which keeps $g$ and $h$
  and halves the vectors, $\mathbf{G}' = \mathbf{G}_1^{e^{-1}} \circ \mathbf{G}_2^{e y^{-\hat n}}$
  and $\mathbf{H}' = \mathbf{H}_1^{e} \circ \mathbf{H}_2^{e^{-1}}$, and set $P' = L^{e^2} P R^{e^{-2}}$;
  the prover folds $\mathbf{a}' = e\mathbf{a}_1 + e^{-1} y^{\hat n} \mathbf{a}_2$,
  $\mathbf{b}' = e^{-1}\mathbf{b}_1 + e\mathbf{b}_2$ and $\alpha' = e^2 d_L + \alpha + e^{-2} d_R$.
  After $k$ folds the key is $(g, G, H; h)$ and the witness has length one.

Base round, when $n = 1$:

* Prover samples $r, s, \delta, \eta \leftarrow \mathbb{Z}_q$ and sends
  $A = \mathrm{Com}(r y b + s y a \,\|\, r \,\|\, s;\ \delta)$ and
  $B = \mathrm{Com}(r y s \,\|\, 0 \,\|\, 0;\ \eta)$ under the current key.
* Verifier sends $e \leftarrow \mathbb{Z}_q^*$.
* Prover sends $r' = r + ae$, $s' = s + be$, $\delta' = \eta + \delta e + \alpha e^2$.
* Verifier accepts iff $P^{e^2} A^{e} B = G^{r'e} H^{s'e} g^{r' y s'} h^{\delta'}$.

The verifier does not fold the generators round by round. It records every
$(L_j, R_j, e_j)$, assembles $\hat P^{e^2} A^e B$ homomorphically from the
statement and the recorded messages, and checks that it opens under the
original key to $(r' y s' \,\|\, r'e\,\boldsymbol{\sigma} \,\|\, s'e\,\boldsymbol{\tau})$ with
blinding $\delta'$, where $\sigma_i, \tau_i$ are the products of challenge
powers that express the folded $\hat{\mathbf{G}}, \hat{\mathbf{H}}$ in the original
generators. That is one multi-scalar multiplication of size $2n + 2$ plus
$2k + 2$ scalar multiplications.

## API

* `ExtractParameters(tape, label, group, n)` derives the key through
  `vecpedersencom.ExtractCommitmentKey`, so $g$ is the canonical generator and
  the other $2n+1$ generators are hashed from the transcript. `NewParameters`
  accepts an existing key of length `2n+1` and can only check its shape;
  parameters from an untrusted source must not be used unless the unknown
  discrete-logarithm relation was established out of band.
* Interactive: `Prover.Round1`, then `Prover.RoundN(e)` for each verifier
  challenge, then `Prover.RoundFinal(e)`; `Verifier.RoundN(message)` returns the
  challenge for each message and `Verifier.Verify(response)` decides. The first
  $k$ prover messages are reductions, the next is the base commitment, and the
  last is the base response. For $n = 1$ there are no reductions.
* Non-interactive: `Prover.ProveNonInteractively(tape)` and
  `Verifier.VerifyNonInteractively(tape, proof)`. Both append a domain
  separator, the parameters, the statement and every prover message to the
  transcript and extract each challenge after the message it answers, so a proof
  is bound to whatever context the caller put on the transcript beforehand. A
  zero challenge is rejected and re-extracted; the loop is deterministic for both
  parties.

Every received message is validated through its constructor (non-nil, in the
prime-order subgroup) and the verifier additionally checks that it belongs to the
expected group and arrives in the expected round.

## Security

* Perfect completeness and perfect special honest-verifier zero knowledge, and
  computational witness-extended emulation under the discrete-logarithm
  assumption for the $2n+2$ generators (Bulletproofs+ Theorem 1). The
  extractor needs a $(4, \ldots, 4, 5)$-transcript tree of depth $k+1$, which is
  the form used by Lindell and Segev in their extraction proofs.
* The non-interactive variant is the multi-round Fiat–Shamir transform; its
  knowledge error grows only linearly in the number of random-oracle queries
  (Attema, Fehr and Klooß). Challenges are elements of $\mathbb{Z}_q^*$, so
  $q$ must be large enough for the required soundness; the Lindell–Segev
  arguments require $q > 2^{2\kappa_c - 1}$. `NewParameters` does not
  enforce that bound; `paillierrange.NewParameters` does, so a standalone
  user must choose the group accordingly.
* The prover's masks $d_L, d_R, r, s, \delta, \eta$ must come from a
  cryptographically secure source; zero knowledge depends on them.
* The prover holds one current key and replaces it with `Fold` every round;
  the folded key is revalidated as a vector Pedersen key, which rejects
  repeated or identity generators. For honest folds that happens with
  probability about $1/q$ per round, so it only affects completeness
  negligibly. The verifier never folds: it keeps the original key and tracks
  exponents.
* The fixed-challenge simulator is not implemented.

## Reference

<!-- paper: docs/papers/2020-735.pdf [Section 3.1, Figure 1, Theorem 1] -->
* Chung, Han, Ju, Kim, Seo. [Bulletproofs+: Shorter Proofs for Privacy-Enhanced Distributed Ledger](https://eprint.iacr.org/2020/735).
<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Appendix F] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Appendix F (the relation $\mathcal{R}_{\mathsf{wmIP}}$ and its use in the aggregated range proof).
<!-- paper: docs/papers/2021-1377_20220216_141149.pdf -->
* Attema, Fehr, Klooß. [Fiat-Shamir Transformation of Multi-Round Interactive Proofs](https://eprint.iacr.org/2021/1377).
