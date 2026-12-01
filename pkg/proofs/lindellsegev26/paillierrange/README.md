# Lindell–Segev Paillier range argument

This package implements the argument system Lindell and Segev denote
$\Pi_{\mathsf{PaillierRange}[\tau,m]}$ (Appendix C.2 of their paper): a proof
that a Paillier ciphertext $c$ under a modulus $N$ encrypts a value
$x \in [0, 2^{\tau m})$. The value is written in base $2^\tau$, each digit is
committed on the curve with a Pedersen commitment, the consistency
Σ-protocol of package `consistency` binds the ciphertext to those commitments
over the integers, and the aggregated range proof of package `aggrange` shows
that every digit lies in $[0, 2^\tau)$.

**Not a Σ-protocol.** The argument has $2(\mu + 1) + 1$ moves with
$\mu = \log_2(\tau m) + 2$: the three moves of the consistency Σ-protocol
run in parallel with the aggregated range proof, which is one round of
`aggrange` on top of the recursive `wip` argument. It is exposed as
`Prover`/`Verifier` with explicit rounds and as a non-interactive variant
over a transcript. The two sub-arguments share the digit commitments $P_j$
in their statements, and the binding of Pedersen commitments is what ties
their witnesses together; this is the paper's single argument, not an AND of
independent proofs over a shared variable. Neither half suffices alone: the
Σ-protocol only shows that the digits and the plaintext are the same small
rationals, and the range proof only speaks about the commitments.

In the two-party ECDSA key generation this replaces the proof that the
Paillier encryption of the key share is in range, without decomposing the
share into thirds.

## Relation

Let $\mathbb{G}$ be a group of prime order $q$ with the $2\tau m + 2$ generators
of the `aggrange` parameters, and write $\mathrm{valid}_\ell(N) = 1$ when
$N > 2^\ell$, no prime below $2^\ell$ divides $N$, and $\gcd(N, \varphi(N)) = 1$.
The relation is

$$
\mathcal{R}_{\mathsf{PaillierRange}[\tau,m]} = \left\{ \big((N, c);\ (x, \omega)\big) :
c = \mathrm{Enc}_N(x; \omega),\ x \in \{0, \ldots, 2^{\tau m} - 1\},\ \mathrm{valid}_\ell(N) = 1 \right\}.
$$

The scalar field must satisfy $q > 2^{\mathrm{MaskBits} + 1}$ for the
Σ-protocol and $q > 2^{2\kappa_c - 1}$ for the range proof, which
`NewParameters` checks; `MaskBits` and the other constants are those of
package `consistency`.

## Protocol

With $x = \sum_{j} x_j 2^{\tau j}$, $x_j \in [0, 2^\tau)$, and the Pedersen key
$(g, h)$ of the range proof:

1. Prover samples $\rho_j \leftarrow \mathbb{Z}_q$ and sends $P_j = g^{x_j} h^{\rho_j}$.
2. Prover and verifier run the consistency Σ-protocol on the statement
   $(N, c, P_0, \ldots, P_{m-1})$ with witness $(x, \omega, \rho_0, \ldots, \rho_{m-1})$.
3. Prover and verifier run `aggrange` on the instance $(P_0, \ldots, P_{m-1})$
   with witness $((x_j), (\rho_j))$.

Steps 2 and 3 run in parallel, as in the paper's round count of
$2(\mu + 1) + 1$ with $\mu = \log_2(\tau m) + 2$:

* `Prover.Round1` returns $(P_j)$, the Σ-protocol commitment and the range
  proof's bit commitment $A$; `Verifier.Round1` returns the Σ-protocol
  challenge bytes together with $(y, z)$.
* `Prover.Round2` returns the Σ-protocol response together with the first
  message of the inner `wip` argument; `Verifier.Round2` runs the Σ-protocol's
  `Verify` and returns the first inner challenge.
* `Prover.RoundN`/`RoundFinal` and `Verifier.RoundN`/`Verify` forward the
  remaining `wip` rounds.

Non-interactively, `Prover.ProveNonInteractively(tape)` and
`Verifier.VerifyNonInteractively(tape, proof)` bind a domain separator, the
parameters and the statement, absorb $(P_j)$ and the Σ-protocol commitment,
extract the $t\ell$ challenge bits, absorb the response, and then run the
`aggrange` argument on the same transcript. The Σ-protocol challenge is thus
derived before the range argument's bit commitment $A$ is absorbed: the two
arguments are composed sequentially rather than in parallel, which is sound
because $(P_j)$, the statement both share, is fixed before either challenge.
A `Proof` is $(P_j)$, the Σ-protocol commitment and response, and the
`aggrange` proof.

The Σ-protocol's Pedersen equations are checked as one random linear
combination whose coefficients are sampled on every verification, so
`NewVerifier` requires a PRNG even for the non-interactive variant.

## Preconditions on $N$

* $\gcd(N, \varphi(N)) = 1$ is **not** checked here. The key owner proves it
  once, when the key is generated (for example with a Paillier-$N$ proof); the
  verifier of this argument must have verified that proof.
* The other two conditions of $\mathrm{valid}_\ell(N)$ are checked by the
  Σ-protocol's `ValidatePublicKey`, which `NewVerifier` calls early and
  `Verify` calls again: $N$ has no prime factor below $2^\ell$ and at least
  `MinModulusBits` bits.
* `NewStatement` and the verifier require $c$ to be a unit modulo $N^2$.

## Security

* Completeness error at most $2^{-\kappa_s}$, statistical special
  honest-verifier zero knowledge with distance at most $2^{-\kappa_s}$, and
  statistical witness-extended emulation for
  $\mathcal{R}_{\mathsf{PaillierRange}[\tau,m]} \cup \mathcal{R}_{\mathrm{DLR}}$
  (Theorem C.1). The Σ-protocol contributes the completeness error and the
  zero-knowledge distance; its extractor yields bounded integers $x_j$ with
  $c = \mathrm{Enc}_N(\sum_j x_j 2^{\tau j})$, and the range proof's extractor
  shows $x_j \in [0, 2^\tau)$ so that $x \in [0, 2^{\tau m})$ over the
  integers.
* The $P_j$ are perfectly hiding, so revealing them in the first round costs
  nothing; the simulator commits to zero.
* The non-interactive variant is the multi-round Fiat–Shamir transform; the
  Σ-protocol uses $t = \lceil \kappa_c / \ell \rceil$ repetitions for that
  reason.
* The digit blindings, the Σ-protocol state and the inner masks must come
  from a cryptographically secure source; zero knowledge depends on them.
* The honest-prover checks in `NewProver` are convenience checks; soundness
  rests on the verifier alone.

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Appendix C.2] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Appendix C.2.
