# lindell17/signing

This package implements Lindell17 ECDSA signing rounds for an authorized
two-shareholder MSP quorum, with the signing-phase proof of Lindell and
Segev: the secondary accompanies its encrypted partial signature with a
zero-knowledge proof that it is well formed, and the primary verifies that
proof before decrypting. A malformed message is therefore rejected before
any secret enters the decision, so the global abort of Lindell17 is no
longer needed; the paper proves that this gives UC security.

At signing time both cosigners convert their MSP share for the selected
unanimity quorum to an additive share with the MSP reconstruction
coefficients. The primary's additive share enters the computation only
under encryption, through its DKG ciphertexts.

## The encrypted partial signature

With the primary's d encrypted share components c_i, its reconstruction
coefficients λ_i for this quorum, the signature value r and the secondary's
additive share x2, nonce share k2 and digest m', the secondary computes

* the scaled key ciphertext `c'_key = ⊕_i (r·λ_i mod q) ⊙ c_i`, whose
  plaintext is r·x1 for the primary's additive share x1 and lies below
  `K = d·q·2^(τ·m)` (`lindell17.KeyBound`), since the DKG proved every
  component below `2^(τ·m)`;
* `c = Enc(w1·m' + w2·r + w3·q; w4) ⊕ (w1 ⊙ c'_key)` with
  `w1 = k2⁻¹ mod q`, `w2 = k2⁻¹·x2 mod q`, `w3 = ρ` uniform in
  `[0, (K + 2q)·2^κs)` and `w4` a fresh Paillier nonce
  (`paillierecdsa.EncryptPartialSignature`);
* a Fiat–Shamir proof of `paillierecdsa` for the statement
  `(N, c'_key, c, Q2, m', r, R2)`, under the primary's integer-commitment
  parameters from the shard.

The plaintext of `c` reduces modulo q to `k2⁻¹·(m' + r·(x1 + x2))`. The
primary recomputes `c'_key` from its own stored ciphertexts and `Q2` from the
secondary's lifted public share, verifies the proof, decrypts `c` with
centred signed decoding and finishes the signature as before.

## Bounds

The proof's promise relation admits witnesses up to `κs + κc + 1` bits
beyond the honest ranges, possibly negative. Centred decoding is exact for
all of them provided the primary's modulus satisfies
`N > 2·(2q·B12 + q·B3 + K·B12)` with `B12 = q·2^(κs+κc+1)` and
`B3 = (K + 2q)·2^(2κs+κc+1)`, which is the paper's bound with the key bound
`K` in place of `q²`. Each extra component adds a bit to the figures below,
which hold for one component:

| curve order | proven range τ·m | bound on N |
|---|---|---|
| 256 bits (secp256k1, P-256) | 256 bits | about 2^1059 |
| 384 bits (P-384) | 512 bits | about 2^1571 |
| 521 bits (P-521) | 1024 bits | about 2^2357 |

The proven range is rounded up to a power of two because the Bulletproofs+
argument folds it, so for P-521 the bound exceeds the 2048 bits the paper
reports for that curve; it stays below the 3072-bit production minimum. Both
cosigner constructors enforce the bound, as do the DKG and the trusted dealer
when they create the shard.

## Deviations from the paper

* **The key ciphertext is a combination of components.** The paper has a
  single `c_key` and uses `r ⊙ c_key`. Here `c'_key` combines the primary's
  d component ciphertexts with the reduced public coefficients
  `r·λ_i mod q`, and the proof's statement takes `c'_key` directly. The
  masking range of ρ, the bounds on `w3` and the bound on `N` scale with
  `K` as above; for d = 1 and a 256-bit curve they are the paper's up to
  the factor `1 + 2/q` that the exact carry bound adds.
* **The challenge has κc bits**, not κc − 1; see the `paillierecdsa`
  README.
* **The pseudorandom zero-share refresh is gone.** Earlier versions of this
  package refreshed the additive shares with PRZS before encryption. In a
  two-party sharing the two zero shares cancel inside the ciphertext, and
  the proof's statement must name the public point of the share that was
  actually used, so the refresh was dropped rather than proven.
* **Commitment-parameter setup.** The paper has P1 generate its
  integer-commitment parameters once at installation; this repository
  generates and proves them in the DKG and stores them in the shard.

## Operational requirements

- Signing requires exactly two authorized shareholders and accepts only the
  Fischlin or Randomised Fischlin non-interactive compiler for the
  discrete-log proofs of knowledge, which need straight-line extraction.
  The partial-signature proof is always compiled with Fiat–Shamir, as the
  paper prescribes: the UC simulator never extracts its witness. Both
  parties must select the same compiler.
- The caller-provided `io.Reader` must be a cryptographically secure random
  source.
- Every signing run needs a fresh session identifier. The proofs and
  commitments are bound to it, but the package does not check freshness
  itself; that is the caller's session orchestration.
- Shards must come from the DKG or the trusted dealer of this package
  version: they carry the integer-commitment parameters and the local
  encrypted components the proof needs.

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Section 3; Appendix D] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028), Section 3 and Appendix D.
<!-- paper: docs/papers/2017-552_20250327_155133.pdf [Section 3.3, Protocol 3.2] -->
* Lindell. [Fast Secure Two-Party ECDSA Signing](https://eprint.iacr.org/2017/552), Section 3.3, Protocol 3.2.
