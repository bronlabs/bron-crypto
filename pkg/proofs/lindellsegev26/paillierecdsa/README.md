# Lindell–Segev partial-signature proof

This package implements the argument Lindell and Segev denote
$\Pi_{\mathsf{PaillierECDSA}}$ (Section 3 and Appendix D of their paper):
the proof with which $P_2$ shows that its last signing message in Lindell's
two-party ECDSA, the Paillier ciphertext $c$ of the partial signature, was
computed correctly from $P_1$'s encrypted key share $c_{\mathrm{key}}$, its
nonce point $R_2$, its public share $Q_2$, the digest $m'$ and the signature
value $r$. With it, $P_1$ rejects a malformed $c$ before decrypting it and no
bit of its nonce share leaks through the abort decision, which is what
removes the global abort of Lindell17. The paper proves that this upgrades
the protocol to UC security.

**Σ-protocol.** Three moves, public coin, with a simulator and 2-special
soundness for the promise relation below, so it implements `sigma.Protocol`
and is meant to be compiled with Fiat–Shamir, which is what the paper does.
Plain Fiat–Shamir suffices because the UC simulator never has to extract the
witness; the extractor is only used in a reduction to strong RSA and
factoring, which may rewind.

## Relation

Let $\mathbb{G}$ be a group of prime order $q$ with generator $G$, let $N$
be $P_1$'s Paillier modulus and let $(N_{\mathrm{ped}}, g, h)$ be integer
commitment parameters. The protocol is parameterised by a public bound $K$.
The common input is $(N, c'_{\mathrm{key}}, c, Q_2, m', r, R_2)$ with
$m', r \in \mathbb{Z}_q$, $Q_2, R_2 \in \mathbb{G}$,
$c'_{\mathrm{key}}, c \in \mathbb{Z}_{N^2}^*$, the plaintext of
$c'_{\mathrm{key}}$ below $K$, and $N$ above the modulus bound given below.
In the paper $c'_{\mathrm{key}} = r \odot c_{\mathrm{key}}$ encrypts
$r x_1 < q^2$ for $P_1$'s key share $x_1$, so $K = q^2$; both parties
compute it from the common input, and this package takes it as the input.
The witness is $(w_1, w_2, w_3, w_4)$ with

$$
w_1 R_2 = G,\qquad w_2 R_2 = Q_2,\qquad w_4 \in \mathbb{Z}_N^*,\qquad
c = \mathrm{Enc}_N(w_1 m' + w_2 r + w_3 q;\ w_4) \oplus (w_1 \odot c'_{\mathrm{key}}).
$$

An honest $P_2$ has $w_1 = k_2^{-1} \bmod q$, $w_2 = k_2^{-1} x_2 \bmod q$,
$w_3 = \rho \leftarrow [0, (K + 2q) \cdot 2^{\kappa_s})$ and $w_4$ the
Paillier nonce. These are the YES instances. The plaintext of $c$ then
equals $k_2^{-1}(m' + r(x_1 + x_2)) + \rho q$, so after centred decoding it
reduces modulo $q$ to $k_1 s$ for the signature value $s$. The range of
$\rho$ exceeds the integer carry $L < K + 2q$ of that plaintext by the
factor $2^{\kappa_s}$ the simulation argument of Appendix D.2 needs; for
$K = q^2$ it is $(q^2 + 2q) \cdot 2^{\kappa_s}$, the paper's
$q^2 \cdot 2^{\kappa_s}$ up to the factor $1 + 2/q$ that the exact carry
bound adds.

The relation is a promise relation. A cheating prover may use **meaningful
slack** witnesses, $w_1, w_2 \in [\pm B_{12}]$ with
$B_{12} = q \cdot 2^{\kappa_s + \kappa_c + 1}$ and $w_3 \in [\pm B_3]$ with
$B_3 = (K + 2q) \cdot 2^{2\kappa_s + \kappa_c + 1}$, possibly negative,
which still satisfy the equations. The modulus bound
$N > 2(2q B_{12} + q B_3 + K B_{12})$ keeps every such plaintext below $N/2$
in absolute value, so $P_1$'s centred decoding recovers it exactly and the
signature it derives is still correct; for $K = q^2$ it is just below the
paper's simplified $q^3 \cdot 2^{2\kappa_s + \kappa_c + 3}$. The only
other possibility is an **exceptional** witness with
$\gcd(w_1, N) \notin \{1, N\}$, i.e. a factor of $P_1$'s modulus. Nothing
else is accepted except with negligible probability.

Why three committed witnesses: $w_1$, $w_2$ and $w_3$ each enter the
plaintext linearly, $w_1$ also multiplies $x_1$, which $P_2$ does not know,
and the curve equations tie $w_1$ and $w_2$ to the points only modulo $q$.
Bounding the plaintext therefore needs an integer bound on each of the three
separately, hence one integer commitment and one range-checked response per
witness.

## Protocol

Public parameters: $\kappa_s$, $\kappa_c$, the group, and the integer
commitment parameters, an `intcom` key with $(g, h) = (s, t)$.

1. Prover samples $r_{W_i} \leftarrow [0, N_{\mathrm{ped}} \cdot 2^{\kappa_s})$
   and sends $W_i = g^{w_i} h^{r_{W_i}}$ for $i = 1, 2, 3$; samples masks
   $w'_1, w'_2 \leftarrow [0, q \cdot 2^{\kappa_s + \kappa_c})$,
   $w'_3 \leftarrow [0, (K + 2q) \cdot 2^{2\kappa_s + \kappa_c})$ and
   $r'_{W_i} \leftarrow [0, N_{\mathrm{ped}} \cdot 2^{2\kappa_s + \kappa_c})$
   and sends $W'_i = g^{w'_i} h^{r'_{W_i}}$, $G' = w'_1 R_2$,
   $Q'_2 = w'_2 R_2$ and
   $c'_{\mathrm{enc}} = \mathrm{Enc}_N(w'_1 m' + w'_2 r + w'_3 q;\ r_{\mathrm{enc}}) \oplus (w'_1 \odot c'_{\mathrm{key}})$
   with $r_{\mathrm{enc}} \leftarrow \mathbb{Z}_N^*$.
2. Verifier sends a uniformly random $\kappa_c$-bit integer $e$.
3. Prover sends $w''_i = w'_i + e w_i$ and $r''_{W_i} = r'_{W_i} + e r_{W_i}$
   over the integers, and $r''_{\mathrm{enc}} = r_{\mathrm{enc}} w_4^{\,e} \bmod N$.
4. Verifier accepts iff every element lies in its group,
   $0 \le w''_1, w''_2 < B_{12}$, $0 \le w''_3 < B_3$,
   $0 \le r''_{W_i} < N_{\mathrm{ped}} 2^{2\kappa_s + \kappa_c + 1}$,
   $w''_1 R_2 = eG + G'$, $w''_2 R_2 = eQ_2 + Q'_2$,
   $g^{w''_i} h^{r''_{W_i}} = W'_i W_i^{\,e}$ for $i = 1, 2, 3$, and
   $\mathrm{Enc}_N(w''_1 m' + w''_2 r + w''_3 q;\ r''_{\mathrm{enc}}) \oplus (w''_1 \odot c'_{\mathrm{key}}) = (e \odot c) \oplus c'_{\mathrm{enc}}$.

The simulator commits the $W_i$ to zero, samples the responses uniformly
from the mask ranges $[0, q 2^{\kappa_s + \kappa_c})$ and
$[0, B_\rho 2^{\kappa_s + \kappa_c})$, which is where an honest response
lies up to the shift $e w_i$, and solves the first message for them.

`EncryptPartialSignature` computes $c$ for a witness; it is what the signing
protocol uses to form $P_2$'s message, and what `ValidateStatement`
recomputes. `CombineCiphertexts` forms $c'_{\mathrm{key}}$ from component
ciphertexts and public coefficients.

## Deviations from the paper

* **Explicit key bound $K$ and $c'_{\mathrm{key}}$ as input.** The paper fixes
  $c'_{\mathrm{key}} = r \odot c_{\mathrm{key}}$ with $x_1 < q$ and hence
  $\rho \in [0, q^2 \cdot 2^{\kappa_s})$, $B_3 = q^2 \cdot 2^{2\kappa_s + \kappa_c + 1}$
  and $N > q^3 \cdot 2^{2\kappa_s + \kappa_c + 3}$. This package takes
  $c'_{\mathrm{key}}$ and a bound $K$ on its plaintext as parameters and
  derives those three quantities from $K$ as stated above. With an
  MSP-shared key the primary's additive share is a public combination of
  $d$ component ciphertexts, each proven below $2^{\tau m}$ at key
  generation, and the bound is $K = d \cdot q \cdot 2^{\tau m}$; the
  combination uses the reduced coefficients $r \lambda_i \bmod q$ so that
  $K$ does not pick up a further factor $q$. For $d = 1$ and a 256-bit
  curve the ranges are the paper's up to the factor $1 + 2/q$ in the range
  of $\rho$ and in $B_3$.
* **Challenge size.** The paper samples $e \leftarrow [0, 2^{\kappa_c - 1})$
  so that challenge differences stay below $2^{\kappa_c - 1}$, the
  hypothesis of the strong-RSA statement it invokes (Hazay, Lindell and
  Makriyannis, Proposition 2.16). This package samples
  $e \leftarrow [0, 2^{\kappa_c})$ because the repository's Fiat–Shamir
  compiler requires a $\kappa_c$-bit soundness error. Every bound of the
  paper is derived using only $e < 2^{\kappa_c}$ and is unchanged. The
  strong-RSA hypothesis becomes a difference below $2^{\kappa_c}$, which
  still is astronomically smaller than the prime factors of a 2048-bit
  $N_{\mathrm{ped}}$, the only thing the hypothesis is there for.
* **Bounded response blindings.** The paper does not bound
  $r''_{W_i} = e r_{W_i} + r'_{W_i}$. The verifier here rejects
  $r''_{W_i} \ge N_{\mathrm{ped}} 2^{2\kappa_s + \kappa_c + 1}$ before any
  exponentiation. An honest value lies below
  $N_{\mathrm{ped}} 2^{\kappa_s + \kappa_c} + N_{\mathrm{ped}} 2^{2\kappa_s + \kappa_c}$,
  which is under the bound, and the simulator samples $r''_{W_i}$ from half
  of it, so completeness and zero knowledge are unaffected; the bound only
  restricts a prover. Without it a malicious prover could send blindings of
  arbitrary size and make the verifier's work in
  $h^{r''_{W_i}}$ grow with the proof it chose.

## Integer commitment parameters

The commitments are ring-Pedersen commitments over an RSA modulus, package
`intcom`. The paper's Appendix D.1 has $P_1$, the verifier, generate
$(N_{\mathrm{ped}}, g, h)$ and prove $g \in \langle h \rangle$; binding then
holds for a corrupted prover because the honest verifier generated the
parameters, and hiding holds for a corrupted verifier because the proof
guarantees $g \in \langle h \rangle$ for any modulus. Package `prm` is
exactly that proof on an `intcom` key, so it is reused as is. Its cost is
paid once per $P_1$ installation: the parameters and the proof can be
generated once, cached by every $P_2$ after verification, or hard-wired, as
the paper notes. No Lindell17-specific setup would be cheaper where it
matters, since nothing of it runs per signature.

## Security

* Perfect completeness. Statistical honest-verifier zero knowledge: each
  response is a mask plus a term at most $2^{-\kappa_s}$ of the mask's range,
  and the commitments are statistically hiding under $g \in \langle h \rangle$.
* Special soundness for the promise relation under strong RSA for
  $N_{\mathrm{ped}}$ (Theorem 3.1, Appendix D.3): two accepting transcripts
  give bounded integer openings of the $W_i$ or a strong-RSA solution; the
  curve and Paillier equations then yield the witness, or a factor of $N$.
  `SoundnessError` is $\kappa_c$ bits.
* `ValidatePublicKey`, called by `Verify`, `RunSimulator` and
  `ValidateStatement`, enforces the modulus bound above, which makes
  centred decoding exact for every meaningful slack witness (Appendix D.5
  with $K$ in place of $q^2$). That $N$ has at least 2048 bits, and that
  $\gcd(N, \varphi(N)) = 1$, are established when $P_1$'s key is generated;
  the verifier here is $P_1$ itself.
* The masks, commitment randomness and nonces must come from a
  cryptographically secure source; zero knowledge depends on them. `State`
  and `Witness` are secret material.
* `ValidateStatement` runs only for an honest prover; soundness rests on
  `Verify` alone.

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Section 3; Appendix D.1, D.2, D.3, D.5] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Section 3 and Appendix D.
<!-- paper: docs/papers/2025-081_20260317_144819.pdf [Section 3.2; Proposition 2.16] -->
* Hazay, Lindell, Makriyannis. [Integer Commitments, Old and New Tools](https://eprint.iacr.org/2025/081).
