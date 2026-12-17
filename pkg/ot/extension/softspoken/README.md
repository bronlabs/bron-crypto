# SoftSpoken OT Extension

Package `softspoken` implements a maliciously secure 1-out-of-2 Random Oblivious
Transfer extension (ROT) with 128-bit messages and random choice bits, in one message
from the receiver to the sender per extension. It is built directly on the semi-honest
correlated OT extension of IKNP03 (the $F_{COTe}$ of KOS15), hardened by the
SoftSpokenOT consistency check and randomised with the correlation robust hash of the
`ot` package.

We follow the designs from:
- [IKNP03](https://doi.org/10.1007/978-3-540-45146-4_9), Section 3, Figure 1, for the
  correlated extension: κ base OTs with the roles reversed, PRG-expanded seeds, the
  masked columns $u_i$ and the transposition into rows; see `cote.go`.
- [KOS15](https://eprint.iacr.org/2015/546), Figure 10 (2022 revision), the "simple
  instantiation of SoftSpokenOT", for the protocol description and the notation
  $ROT^{κ,ℓ}$; the whole protocol is that figure.
- [SoftSpokenOT](https://eprint.iacr.org/2022/192), Figure 9, for the consistency
  check, which Figure 10 specialises to $p = q = 2$ and the repetition code
  ($k_C = 1$, $n_C = κ$); see the comment at the top of `check.go` for the mapping of
  Roy's $U, V, W, R$ onto the columns of this package.
- [DKLs23](https://eprint.iacr.org/2023/765), Section 5.1, for the Fiat–Shamir
  transform of the check: the challenge χ is derived from the transcript after the
  receiver's columns are bound to it instead of being sent by the sender, which makes
  the extension one message, and the statistical parameter $s$ of the figure is raised
  to the computational one because the receiver can brute-force a convenient
  challenge. The same random-oracle model covers the randomisation hash $H$,
  instantiated with `ot.TCCRHash` (SHA-256) and an instance identifier extracted from
  the transcript.

Derandomisation is not part of this package and is done by the caller: chosen or
correlated sender messages follow KOS15 Figure 9, which keeps the receiver's choice
bits random; chosen choice bits take the usual extra bit per OT from the receiver,
$x_j ⊕ c_j$, on which the sender swaps its pair (MR19, Section 3).

## Protocol

Both parties are built from κ = 128 base OTs, for example `ot/base/mrr21` or
`ot/base/vsot`, run with the roles reversed: the extension sender is the base-OT
receiver and its κ choice bits are $Δ$; the extension receiver is the base-OT sender
and holds both 128-bit seeds of every base OT. One `Extend` call produces ℓ random OTs,
ℓ a positive multiple of σ = 128 at most `MaxExtension`.

Run fresh base OTs for each new extension participant pair. Use each role's
base-OT output to initialise exactly one extension participant. For successive
`Extend` calls, keep the same participant pair so the PRG streams continue, and
run matching calls in the same order on both sides.

```
Receiver (base-OT sender: k_i^0, k_i^1)                     Sender (base-OT receiver: Δ_i, k_i^{Δ_i})

Extend(ℓ):  ℓ' = ℓ + σ, m = ℓ/σ
  x <- {0,1}^ℓ'                      (random choice bits, the last σ only for the check)
  t_i^0 = PRG(k_i^0), t_i^1 = PRG(k_i^1)   (ℓ' bits each)
  u_i = t_i^0 ⊕ t_i^1 ⊕ x              ---- u_1..u_κ ---->      t_i = PRG(k_i^{Δ_i})
  keep t_i^0                                                      q_i = Δ_i·u_i ⊕ t_i = t_i^0 ⊕ Δ_i·x
  χ = transcript(…, u_1..u_κ) ∈ F_{2^σ}^m                        χ = transcript(…, u_1..u_κ)
  x̄ = Σ_j x̂_j χ_j + x̂_{m+1}
  t̄^i = Σ_j t̂^i_j χ_j + t̂^i_{m+1}     ---- x̄, t̄^1..t̄^κ ---->  q̄^i = Σ_j q̂^i_j χ_j + q̂^i_{m+1}
                                                                  check q̄^i = t̄^i + Δ_i·x̄ for all i
  rows t_j of [t_1^0 … t_κ^0]                                     rows q_j of [q_1 … q_κ],  q_j = t_j ⊕ x_j·Δ
  output x_j, H(t_j, j), j < ℓ                                    output H(q_j, j), H(q_j ⊕ Δ, j), j < ℓ
```

- **Seeds and PRG.** Each base-OT message keys one `prg`, AES-128 in counter mode
  with the branch bit and the base-OT index in the first nine bytes of the counter
  block, for the life of the participant; every `Extend` takes the next ℓ' bits of
  every stream, so successive extensions use disjoint output and both parties must
  run the same extensions in the same order. This is the PRG expansion of IKNP03
  Section 3 (the reduction of its Appendix B, Figure 3): a PRG turns κ base OTs of
  κ-bit seeds into the $ot^m_k$ the figure consumes. AES-128-CTR under a uniform secret key is a PRG
  under the PRP security of AES by the PRP/PRF switching lemma, with the $q^2/2^{129}$
  term for q output blocks. The starting counter is public and fixed by the index and
  the branch; a PRG needs no unpredictable IV, only that no two streams under one key
  share a counter block, and the same (seed, index, branch) must give the same stream
  on both sides. The seed is used as the key as the base OT hands it out, which is all
  the proof needs: the one seed an honest party holds that the adversary does not
  know is uniform even under the endemic OT of `mrr21`, where a corrupt party may
  choose its own messages, since those are seeds it knows in any case and expands
  itself. The expansion is constant time only where Go uses hardware AES (amd64,
  arm64, s390x); elsewhere `crypto/aes` falls back to table lookups whose timing
  depends on the key.
- **Columns and transposition.** The receiver sends $u_i = t_i^0 ⊕ t_i^1 ⊕ x$ for every
  base OT, ℓ' bits each, and the sender forms $q_i = Δ_i·u_i ⊕ t_i$, which equals
  $t_i^0 ⊕ Δ_i·x$. Both parties transpose their κ × ℓ' bit matrix in 64 × 64 blocks
  with the recursive block-swap method of [Chou17](https://eprint.iacr.org/2017/793)
  (Section 2, Figure 2) into ℓ' rows of κ bits. On its own this is the semi-honest
  $F_{COTe}$: a malicious receiver may use a different choice vector in every column,
  which the check below bounds.
- **Consistency check.** The ℓ' bits of every column are split into m + 1 blocks of
  σ bits read as elements of $F_{2^{128}}$ (`bf128`), and the universal hash
  $h_χ(v̂) = Σ_{j=1}^{m} v̂_j χ_j + v̂_{m+1}$ is applied to x and to every column: the
  dot product with χ is the multilinear hash `multilinearHash` of `check.go` and the
  last block is the mask. The last block is random and enters with coefficient 1, so x̄ reveals
  nothing about the first ℓ choice bits, and those σ rows are discarded. A receiver
  that used different choice vectors in different columns passes only by guessing
  the bits of $Δ$ in the columns where it lied, with probability $2^{-k}$ for $k$
  lies, and a pass then reveals those $k$ bits of $Δ$: the selective-failure leakage
  of KOS15 Section 3.1 and SoftSpokenOT Section 4, which is why a failed check
  latches the participant and the base OTs, and with them $Δ$, are fresh per
  participant pair. Any other deviation passes with probability at most $2^{-σ+1}$
  (SoftSpokenOT Theorem 4.5 with $q = 2$ and $ε = 2^{-σ}$), times the number of
  challenges a receiver can grind under Fiat–Shamir, which is why σ is the
  computational parameter. The receiver's responses are bound to the transcript after
  χ is derived.
- **Randomisation.** The surviving ℓ rows are hashed with `ot.TCCRHash`, the
  multi-instance tweakable circular correlation robust hash of the `ot` package,
  one instance per extension whose 128-bit identifier is extracted from the
  transcript after the columns and the responses are bound to it, so every output
  is bound to the session and to the whole exchange so far and no (instance, j) pair
  repeats across sessions or extensions. The OT index $j$ is the tweak: the two
  hashes of one OT, on $q_j$ and $q_j ⊕ Δ$, share it by design, which is the
  multiplicity μ = 2 of the hash's bound and the correlation the notion covers.
- **Messages.** `RoundExtendP2P` carries the columns and the responses x̄ and
  t̄¹..t̄^κ. It validates that there are κ columns of one common length ℓ' that is a
  multiple of σ of at least 2σ and at most `MaxExtension` + σ, and that exactly κ
  responses are present; the responses are parsed as field elements of exactly 128
  bits. Its origin is checked by the session runner, which calls `Validate` with the
  sender's identity (`network.ValidateIncomingMessages`); `Extend` re-validates the
  contents.
- **Aborts and state.** A failed check is an identifiable abort attributed to the
  receiver, evaluated for all columns before deciding. Any failure after the PRGs
  have been read leaves the streams and the transcript ahead of the counterparty's,
  so the participant then refuses every further `Extend`.

### Outputs

The receiver obtains a `ot.ReceiverOutput` with its ℓ random choice bits and
messages, the sender a `ot.SenderOutput` with both messages of every OT, each an
`ot.Block`. The package is fixed to κ = 128: 128 base OTs
with 128-bit seeds, 128-bit rows and Δ, and 128-bit outputs.

## Differences from the papers

- χ is derived by Fiat–Shamir from the session transcript (DKLs23 §5.1) rather than
  sent by the sender, and the transcript binds the session and the base OTs as well as
  the columns, a superset of what DKLs23 hash; σ = κ = 128 for the same reason.
- The choice bits are random, as in a random OT; the figure's chosen bits are obtained
  by derandomisation outside this package.
- The abort is identifiable; the figure only says "output Abort".
- The hash is keyed per extension by an instance identifier extracted from the
  transcript, where the figure uses one fixed $H$.
- Only the correlation step of IKNP03 Figure 1 is implemented; its final step, where
  the sender encrypts its inputs under $H(j, q_j)$ and $H(j, q_j ⊕ s)$, is the
  randomisation above plus the caller's derandomisation. The cut-and-choose of IKNP03
  Section 4 is replaced by the SoftSpokenOT check.

## Best-effort constant time

The code of this package is written in a best-effort mode to be constant time:
1. The check compares the sender's values against the receiver's responses with
   the constant-time `Select` of `bf128` and `subtle.ConstantTimeCompare`, folds the
   verdict over all κ columns and aborts only afterwards, so the abort does not
   reveal which column failed.
2. Column arithmetic uses `crypto/subtle.XORBytes`, masks and `ot.Block`; the field
   arithmetic of the check is that of `bf128`, constant time in both operands.
3. The hash is `ot.TCCRHash`, SHA-256, constant time on every platform. The PRG is
   AES-128-CTR, constant time only where Go uses hardware AES.
4. The base OT of `mrr21` is not constant time in the choice bits, which here are Δ;
   see its README.

## References
<!-- paper[IKNP03]: docs/papers/978-3-540-45146-4_9.pdf [Section 3, Figure 1; Section 3.1, Lemma 1; Section 1.3] -->
- [IKNP03] Yuval Ishai, Joe Kilian, Kobbi Nissim, Erez Petrank, "Extending Oblivious
  Transfers Efficiently", CRYPTO 2003, [DOI 10.1007/978-3-540-45146-4_9](https://doi.org/10.1007/978-3-540-45146-4_9):
  the extension with a semi-honest receiver (Section 3, Figure 1), its security
  (Section 3.1) and the correlation-robustness requirement on the hash (Section 1.3,
  Lemma 1).
<!-- paper[KOS15]: docs/papers/2015-546_20220916_035217.pdf [Figure 2; Figure 10; Figure 9; Section 4; "Instantiating the Hash Function"] -->
- [KOS15] Marcel Keller, Emmanuela Orsini, Peter Scholl, "Actively Secure OT Extension
  with Optimal Overhead", CRYPTO 2015, revised 2022,
  [eprint 2015/546](https://eprint.iacr.org/2015/546): the correlated OT with errors
  functionality (Figure 2), the protocol as implemented (Figure 10), the universal
  hash of the check and its instantiation note, the derandomisation (Figure 9) left
  to callers.
<!-- paper[SoftSpokenOT]: docs/papers/2022-192_20251118_195730.pdf [Figure 9; Definition 4.1; Section 4] -->
- [SoftSpokenOT] Lawrence Roy, "SoftSpokenOT: Quieter OT Extension from Small-Field
  Silent VOLE in the Minicrypt Model", CRYPTO 2022,
  [eprint 2022/192](https://eprint.iacr.org/2022/192): the consistency check (Figure 9)
  and the hiding property of the universal hash (Definition 4.1).
<!-- paper[DKLs23]: docs/papers/2023-765_20231214_215030.pdf [Section 5.1] -->
- [DKLs23] Jack Doerner, Yashvanth Kondi, Eysa Lee, abhi shelat, "Threshold ECDSA in
  Three Rounds", IEEE S&P 2024, [eprint 2023/765](https://eprint.iacr.org/2023/765):
  the one-message SoftSpokenOT in the random-oracle model (Section 5.1), the
  Fiat–Shamir transform of the check and the rule s → κ.
<!-- paper[Chou17]: docs/papers/2017-793.pdf [Section 2, "Transposing Bit Matrices"; Figure 2] -->
- [Chou17] Tung Chou, "McBits Revisited", CHES 2017,
  [eprint 2017/793](https://eprint.iacr.org/2017/793): the in-place 64 × 64 bit-matrix
  transposition by recursive block swaps (Section 2, Figure 2) that `transpose64`
  implements.
