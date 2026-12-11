# Paillier-key validity proof (GRSB19)

This package implements the proof of Goldberg, Reyzin, Sagga and Baldimtsi
that a Paillier modulus $N$ satisfies $\gcd(N, \varphi(N)) = 1$, the protocol
their paper calls $P_{\mathsf{paillier\text{-}N}}$ (Section 3.2). As Lindell
observes, this is what the second party of two-party ECDSA needs from the
first party's key for its homomorphic operations to be correct, and it is the
condition the Lindell–Segev Paillier range and PDL arguments assume of $N$
without proving it themselves. Lindell and Segev adopt this proof in place of
the Hazay et al. proof Lindell originally used, reporting about a tenfold
saving.

**Not a Σ-protocol.** It is a 2-message public-coin proof in which the
verifier moves first: it sends $m$ random units $\rho_i \in \mathbb{Z}_N^*$
and the prover answers with their $N$-th roots. There is no prover
commitment, and honest-verifier zero knowledge holds because the simulator
picks the roots first and sets $\rho_i = \sigma_i^N$; no simulator for a
given challenge exists, since producing one would mean taking $N$-th roots.
Special soundness fails as well: this is a proof of language membership, not
of knowledge. Accepting transcripts for different challenges never yield the
factorisation, and soundness comes from the density of $N$-th residues
modulo an invalid $N$ rather than from an extractor. The package follows the
convention for non-Σ proofs: `Prover`/`Verifier`
with explicit rounds and `ProveNonInteractively`/`VerifyNonInteractively`
over a transcript.

## Language

With $\alpha$ a public parameter,

$$
L_{\mathsf{paillier\text{-}N}} \cap L_\alpha = \{ N > 0 : \gcd(N, \varphi(N)) = 1 \text{ and no prime below } \alpha \text{ divides } N \}.
$$

The witness is the factorisation, through which the prover computes
$d = N^{-1} \bmod \varphi(N)$. Membership in $L_{\mathsf{paillier\text{-}N}}$
implies that $N$ is square-free and has no prime factors $p, q$ with
$p \mid q - 1$, which is what makes $x \mapsto x^N$ a permutation of
$\mathbb{Z}_N^*$.

## Protocol

With $m = \lceil \kappa / \log_2 \alpha \rceil$:

1. Verifier samples $\rho_1, \ldots, \rho_m \leftarrow \mathbb{Z}_N^*$ and
   sends them (`Verifier.Round1`, a `Challenge`).
2. Prover sends $\sigma_i = \rho_i^{\,d} \bmod N$ for every $i$
   (`Prover.Round1`, a `Proof`).
3. Verifier accepts iff no prime below $\alpha$ divides $N$, every
   $\sigma_i$ lies in $(0, N)$, and $\sigma_i^N = \rho_i \bmod N$ for every
   $i$ (`Verifier.Verify`).

The small-factor check is step 4a of the paper and runs in `NewVerifier`,
by trial division with `nt.HasPrimeFactorBelow`; `Prover.Round1` rejects a
challenge whose values are not units below $N$.

### Parameters

* $\alpha = 2^{16}$ (`Alpha`). The paper's benchmarks find $\alpha = 65537$
  within a few percent of optimal for 2048-bit moduli. It also equals
  $2^\ell$ with $\ell = 16$ of the Lindell–Segev predicate
  $\mathrm{valid}_\ell(N)$, which the `consistency` Σ-protocol checks with
  the same trial division, so a modulus that passes this proof passes that
  check as well.
* $m = \lceil \kappa_c / \log_2 \alpha \rceil = 8$ (`Repetitions`), for a
  soundness error $\alpha^{-m} \le 2^{-\kappa_c}$. The computational
  parameter is used because the non-interactive variant needs it; the
  interactive variant uses the same $m$.

### Non-interactive variant

`Prover.ProveNonInteractively(tape)` and
`Verifier.VerifyNonInteractively(tape, proof)` bind a domain separator with
the parameters and the modulus to the transcript, then derive each $\rho_i$
from it by rejection sampling, as the paper prescribes for 2-message
public-coin protocols whose challenge space has easy membership testing: for
every value they extract $\lceil \log_2 N / 8 \rceil$ bytes under a label
that names the value and the attempt, clear the bits above the bit length
of $N$, and keep the first candidate that is a unit below $N$. The caller
puts the session context on the transcript beforehand; a proof is bound to
it.

## Security

* Perfect completeness and perfect honest-verifier zero knowledge; the
  prover's roots are a deterministic function of the challenge, so the
  prover needs no randomness.
* Honest-verifier zero knowledge only. `Prover.Round1` returns the $N$-th
  roots of whatever units the verifier sends, and a Paillier ciphertext
  $c = (1+N)^m r^N \bmod N^2$ reduces modulo $N$ to $r^N$, so a dishonest
  verifier that submits $c \bmod N$ obtains the nonce $r$ and with it the
  plaintext $m$: the interactive prover is a decryption oracle for the key.
  Run it only against a verifier trusted to sample its challenge honestly,
  which the key owner in two-party ECDSA never has; the protocols in this
  repository use `ProveNonInteractively`, whose challenge comes from the
  random oracle and cannot be chosen.
* Statistical soundness error $2^{-\kappa_c}$ for
  $L_{\mathsf{paillier\text{-}N}} \cap L_\alpha$ (GRSB19 Theorem 3.2, from
  Gennaro, Micciancio and Rabin): when $N$ has no prime factor below
  $\alpha$ and $\gcd(N, \varphi(N)) \ne 1$, at most a $1/\alpha$ fraction of
  $\mathbb{Z}_N^*$ has an $N$-th root.
* The proof does not show that $N$ is a product of exactly two primes, nor
  anything about its size; callers check the bit length of $N$ themselves.
* The root exponent $d$ and the key's CRT constants are secret material.
  The prover is not constant time throughout: the exponentiations modulo
  $p$ and $q$ that compute each root are constant time in $d$, but
  `NewProver` derives $d$ with a variable-time inversion, since
  $\varphi(N)$ is even and the constant-time inversion needs an odd
  modulus, and the CRT recombination of each root multiplies secret
  residues with a variable-time modular multiplication. Both patterns are
  shared with Paillier decryption in this repository. The verifier's checks
  run on public data only.
* `NewProver` checks that the key can be proven, as a convenience for an
  honest prover; soundness rests on the verifier alone.

## Reference

<!-- paper: docs/papers/grsb19.pdf [Section 3.2, Theorem 3.2; Section 4 for the non-interactive variant] -->
* Goldberg, Reyzin, Sagga, Baldimtsi. [Efficient Noninteractive Certification of RSA Moduli and Beyond](https://eprint.iacr.org/2018/057), Section 3.2.
<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Appendix B, "Paillier-key validity proof"] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Appendix B.
<!-- paper: docs/papers/2017-552_20250327_155133.pdf [Section 3.1] -->
* Lindell. [Fast Secure Two-Party ECDSA Signing](https://eprint.iacr.org/2017/552), Section 3.1.
