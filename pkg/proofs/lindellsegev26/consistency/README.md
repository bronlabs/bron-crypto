# Lindell–Segev Paillier–Pedersen consistency Σ-protocol

This package implements the Σ-protocol at the core of the Lindell–Segev
Paillier range argument $\Pi_{\mathsf{PaillierRange}[\tau,m]}$ (Appendix C.2
of their paper): a proof that a Paillier ciphertext $c$ under $N$ and $m$
Pedersen commitments $P_j$ on an elliptic curve are consistent, i.e. that $c$
encrypts $\sum_j x_j 2^{\tau j}$ where $P_j$ commits to $x_j$, with the $x_j$
bounded over the integers.

**Σ-protocol.** Three moves, public coin, with a simulator and 2-special
soundness for the widened statement below, so it implements
`sigma.Protocol` and can be run through `sigma.Prover`/`sigma.Verifier` or
the Fiat–Shamir compiler. The paper presents it as the Σ-protocol half of
$\Pi_{\mathsf{PaillierRange}[\tau,m]}$ and never as a proof on its own. On
its own it shows that the committed digits and the Paillier plaintext are the
same small rationals, not that they are small integers; package
`paillierrange` composes it with the aggregated range proof of package
`aggrange`, which is what makes the digits integers in $[0, 2^\tau)$.

## Relation

Let $\mathbb{G}$ be a group of prime order $q$ with Pedersen key $(g, h)$ and
write $\mathrm{valid}_\ell(N) = 1$ when $N > 2^\ell$, no prime below $2^\ell$
divides $N$, and $\gcd(N, \varphi(N)) = 1$. The honest-prover relation is

$$
\mathcal{R} = \left\{ \big((N, c, P_0, \ldots, P_{m-1});\ (x, \omega, \rho_0, \ldots, \rho_{m-1})\big) :
c = \mathrm{Enc}_N(x; \omega),\ x = \sum_j x_j 2^{\tau j},\ x_j \in [0, 2^\tau),\ P_j = g^{x_j} h^{\rho_j},\ \mathrm{valid}_\ell(N) = 1 \right\}.
$$

The verifier equations alone guarantee the widened statement: there are
integers $\delta$ and $\Delta_j$ with $0 < |\delta| < 2^\ell$ and
$|\Delta_j| < 2^{\mathrm{MaskBits}}$ such that $P_j$ commits to
$\Delta_j \cdot \delta^{-1} \bmod q$ and $c$ encrypts
$\delta^{-1} \sum_j \Delta_j 2^{\tau j} \bmod N$, i.e. the digits and the
plaintext are the same small rationals $\Delta_j / \delta$ reduced modulo $q$
and modulo $N$. They are the same integers only once the committed digits are
known to be small: then $\delta x_j \equiv \Delta_j \pmod q$ with both sides
below $q/2$ gives $\delta x_j = \Delta_j$ over the integers, which is the step
the range proof in `paillierrange` supplies. The constants are $\ell = 16$
challenge bits per repetition, $t = \lceil \kappa_c / \ell \rceil = 8$
repetitions, and masks of $\mathrm{MaskBits} = \tau + \ell + \kappa_s + \lceil \log_2(tm) \rceil$
bits. `NewProtocol` requires $q > 2^{\mathrm{MaskBits} + 1}$ and $\tau$ below
the bit length of $q$.

## Protocol

1. Prover samples, for every repetition $i \in [t]$ and digit $j \in [m]$,
   $r_{i,j} \leftarrow [0, 2^{\mathrm{MaskBits}})$, $\mu_{i,j} \leftarrow \mathbb{Z}_q$
   and a nonce $\omega_i \leftarrow \mathbb{Z}_N^*$, and sends
   $\bar P_{i,j} = g^{r_{i,j}} h^{\mu_{i,j}}$ and
   $c_i = \mathrm{Enc}_N\big(\sum_j r_{i,j} 2^{\tau j};\ \omega_i\big)$.
2. Verifier sends $e_0, \ldots, e_{t-1} \leftarrow \{0,1\}^\ell$ as $t\ell / 8$
   challenge bytes.
3. Prover sends $d_{i,j} = e_i x_j + r_{i,j}$ over the integers,
   $\eta_{i,j} = e_i \rho_j + \mu_{i,j} \bmod q$ and $D_i = \omega^{e_i} \omega_i \bmod N$.
4. Verifier checks $\mathrm{valid}_\ell(N)$ as far as it can (see below), that
   $c$ and every $c_i$ are units modulo $N^2$ and every $D_i$ a unit modulo
   $N$, and for every $i$: $0 \le d_{i,j} \le 2^{\mathrm{MaskBits}}$,
   $c^{e_i} c_i = \mathrm{Enc}_N\big(\sum_j d_{i,j} 2^{\tau j};\ D_i\big)$ and
   $e_i P_j + \bar P_{i,j} = g^{d_{i,j}} h^{\eta_{i,j}}$ for every $j$.

The $tm$ Pedersen equations are verified as one multi-scalar multiplication:
the verifier samples $\lambda_{i,j} \leftarrow \mathbb{Z}_q$ and checks that
$\sum_{i,j} \lambda_{i,j}\big(e_i P_j + \bar P_{i,j} - d_{i,j} g - \eta_{i,j} h\big)$
is the identity (Appendix C.2, step 5(e)ii). A false equation passes with
probability $1/q$. The coefficients come from the protocol's PRNG on every
`Verify` call.

The simulator samples the response uniformly ($d_{i,j}$ below the mask bound,
$\eta_{i,j}$ in the field, $D_i$ a unit) and solves the equations for the
commitment: $\bar P_{i,j} = g^{d_{i,j}} h^{\eta_{i,j}} P_j^{-e_i}$ and
$c_i = \mathrm{Enc}_N(\sum_j d_{i,j} 2^{\tau j}; D_i)\, c^{-e_i}$.

## Preconditions on $N$

* $\gcd(N, \varphi(N)) = 1$ is **not** checked here. The key owner proves it
  once, when the key is generated (for example with a Paillier-$N$ proof); the
  verifier of this protocol must have verified that proof.
* `ValidatePublicKey`, which `Verify` and `ValidateStatement` call, checks the
  other two conditions: $N$ has no prime factor below $2^\ell$ (trial division
  by every such prime) and $N$ has at least $\mathrm{MinModulusBits} = \tau(m-1) + \mathrm{MaskBits} + 2$
  bits, which keeps every plaintext $\sum_j d_{i,j} 2^{\tau j}$ below $N$ so
  that the Paillier equation holds over the integers rather than modulo $N$.
  The size bound is far below any realistic modulus.

## Security

* Completeness error at most $2^{-\kappa_s}$: an honest response
  $e_i x_j + r_{i,j}$ exceeds $2^{\mathrm{MaskBits}}$ with probability below
  $2^{-\kappa_s - \lceil \log_2(tm) \rceil}$ per entry.
* Statistical special honest-verifier zero knowledge with distance at most
  $2^{-\kappa_s}$ (Lindell–Segev Claim C.3): the simulated $d_{i,j}$ are
  uniform where the honest ones are shifted by $e_i x_j < 2^{\tau + \ell}$.
* 2-special soundness: two accepting transcripts with distinct challenge
  bytes differ in some repetition $i$, and $e_i - e_i'$ is invertible modulo
  $N$ because $|e_i - e_i'| < 2^\ell$ and $N$ has no prime factor below
  $2^\ell$. The extractor recovers the rationals $\Delta_j / \delta$ above,
  as the committed digits modulo $q$ from the Pedersen equations and as the
  plaintext modulo $N$ from the Paillier equation, or a discrete-logarithm
  relation between $g$ and $h$ (Claim C.4). `SoundnessError` is $t\ell = \kappa_c$
  bits, so the protocol can be compiled with Fiat–Shamir; the interactive
  variant would need only $\lceil \kappa_s / \ell \rceil$ repetitions but
  uses the same $t$.
* The masks, blindings and nonces must come from a cryptographically secure
  source; zero knowledge depends on them. `State` is secret material.
* `ValidateStatement` runs only for an honest prover; soundness rests on
  `Verify` alone.
* The prover's range check and digit decomposition are constant time in the
  witness: the check is a constant-time comparison against $2^{\tau m}$ and
  digit $j$ is the value shifted right by $\tau j$ and truncated to $\tau$
  bits, so no branch and no memory access depends on the bits of $x$.

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Appendix C.2] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Appendix C.2.
