# Vector Pedersen Commitments

Prime-order vector (generalised) Pedersen commitments. A commitment to a
vector of scalars `m = (m_1, …, m_n)` with randomness `r` is the single group
element

```
C = g_1^{m_1} · … · g_n^{m_n} · h^r
```

over a prime-order group with `n + 1` generators `g_1, …, g_n, h`. The scheme
is **perfectly hiding** (for uniform secret `r`, `C` is uniform and independent
of `m`) and **computationally binding** under the discrete-log assumption,
provided nobody knows a non-trivial discrete-log relation among the generators.
It is additively homomorphic and re-randomisable. With `n = 1` it is exactly
`pedersencom`, whose API this package mirrors.

## Types

- `CommitmentKey`: the public common reference string, the generators
  `g_1, …, g_n` and `h`. Holds no secret. Keys produced by the sampling and
  extraction constructors use the group's canonical generator as `g_1`, as
  `pedersencom` does for `g`.
- `TrapdoorKey`: a `CommitmentKey` plus the secret `lambda_i = log_{g_1}(g_i)`
  for `i ≥ 2` and `mu = log_{g_1}(h)`. Its holder can equivocate, so it is
  **not binding** against them; share only the exported public key.
- `Message`: the committed vector; its length must match the key.
- `Witness`: the secret randomness `r`. Keep private until opening.
- `Commitment`: the group element `C`.

All five implement CBOR encoding. Decoding routes through the constructors, so a
decoded value is structurally valid; however, `CommitmentKey` decoding cannot
verify the unknown-discrete-log precondition (see below).

## Key Generation

Binding fails if the committer knows a relation among the generators. Generate
keys so that no relation is known:

- `SampleCommitmentKey(group, n, prng)`: pairs the canonical generator `g_1`
  with `n` uniformly random group elements `g_2, …, g_n, h`, never sampled as
  powers of one another.
- `ExtractCommitmentKey(transcript, label, group, n)`: pairs the canonical
  generator `g_1` with `g_2, …, g_n, h` derived by hashing transcript output
  into the group (nothing-up-my-sleeve). Reproducible by all parties sharing the
  transcript; `label` domain-separates the key.
- `NewCommitmentKeyUnchecked(gs, h)`: only rejects nil, identity, or repeated
  generators. Use it **only** when the unknown-relation precondition has been
  established by a trusted setup or ceremony. A `CommitmentKey` from an
  untrusted source, including one decoded from CBOR, must not be accepted as a
  binding CRS.

For testing or simulation, `SampleTrapdoorKey(group, n, prng)` /
`NewTrapdoorKey(g_1, lambdas, mu)` produce a key whose trapdoor is deliberately
known.

## Commit, Open, Re-randomise

- `key.CommitWithWitness(message, witness)`: deterministic `C`, computed as one
  multi-scalar multiplication.
- `commitments.Commit(key, message, prng)`: samples a fresh witness and returns
  `(commitment, witness)`.
- `key.Open(commitment, message, witness)`: recomputes and compares, returning
  `commitments.ErrVerificationFailed` on mismatch.
- `key.ReRandomise(commitment, witnessShift)` / `commitments.ReRandomise(key,
  commitment, prng)`: blind a commitment with extra randomness, yielding an
  unlinkable commitment to the same vector.

## Homomorphism

`CommitmentOp` multiplies commitments, which adds the underlying vectors and
witnesses; `MessageOp`/`WitnessOp` and the `…ScalarOp` / `…OpInv` variants apply
the matching component-wise field operations. `Shift(commitment, message)`
multiplies in `Π g_i^{message_i}`, changing the committed vector while keeping
the witness. The key implements `commitments.HomomorphicCommitmentKey`; it does
not expose a message group, because the repository has no vector-space
structure type for `Z_q^n`.

## Folding

Inner-product arguments halve their generator vectors every round.
`key.Fold(v, w)` views a key of length `2m+1` as `(g_1, V, W; h)` with `V`, `W`
of equal even length `m` and returns `(g_1, V', W'; h)` with
`V'_i = V_i^{v_0} · V_{i+m/2}^{v_1}` and `W'_i = W_i^{w_0} · W_{i+m/2}^{w_1}`.
The first generator and `h` are kept, so the halved key is still a vector
Pedersen key and a commitment under it to a folded message equals a commitment
under the original key to the expanded message.

## Trapdoor

A `TrapdoorKey` can `Equivocate(message, witness, newMessage, prng)`, computing a
witness `r'` that opens an existing commitment to a different vector via
`r' = r + mu^{-1} ((m_1 − m'_1) + Σ_{i≥2} lambda_i (m_i − m'_i))`. This is the
standard simulation tool; it also demonstrates why the trapdoor must stay
secret. `Export()` returns the public `CommitmentKey` without the trapdoor.

## Reference

<!-- paper: docs/papers/ped91.pdf -->
- [Pedersen, T.P. (1992). Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing.](https://link.springer.com/chapter/10.1007/3-540-46766-1_9)
<!-- paper: docs/papers/2017-1066_20220414_014622.pdf [Section 2.2, Definition 7] -->
- [Bünz et al. (2018). Bulletproofs: Short Proofs for Confidential Transactions and More](https://eprint.iacr.org/2017/1066), Section 2.2, Definition 7 (vector Pedersen commitments).
