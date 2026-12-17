# `rvole`: OT-Based Random Vector OLE

The packages under `mpc/rvole` implement the random vector oblivious linear
evaluation of [DKLs23](https://eprint.iacr.org/2023/765), Protocol 5.2, realising the
functionality $F_{RVOLE}(q, ℓ)$ of its Functionality 5.1: Alice inputs $a ∈ Z_q^ℓ$ and
receives $c$, Bob receives a random $b ∈ Z_q$ and $d$, with $c_i + d_i = a_i · b$ for every
$i$. It is the multiplication step of DKLs23 signing.

The protocol consumes $ξ$ random OTs whose outputs are keys and turns them into the
correlation. Two subpackages supply the OTs: `softspoken` runs them as one
`ot/extension/softspoken` extension over κ = 128 base OTs, `bbot` runs them directly as
`ot/base/mrr21` base OTs. This package holds what both share: the number of OTs
(`OTCount`), the expansion of one OT output into a whole row (`ExpandRow`) and the
derivation of the gadget vector (`DeriveGadget`).

## Protocol

Bob is the OT receiver and Alice the OT sender. Both run on the same two-party session
as the OTs.

```
Alice (a ∈ Z_q^ℓ)                                       Bob
g = H(sid, Alice, Bob, ℓ, ξ) ∈ Z_q^ξ                    g = H(sid, Alice, Bob, ℓ, ξ)
                   <==== ξ random OTs, one per row ====>
Multiply: both keys k_j^0, k_j^1 of OT j                Choose: β ∈ {0,1}^ξ the choice bits,
  α_j^c = Expand(sid, k_j^c) ∈ Z_q^{ℓ+ρ}                  k_j the received key of OT j
  c_i = −Σ_j g_j α^0_{j,i}                                γ_j = Expand(sid, k_j) ∈ Z_q^{ℓ+ρ}
  â <- Z_q^ρ                                              output b = ⟨g, β⟩
  ã_j = α_j^0 − α_j^1 + (a ‖ â)
  θ = transcript(…, ã) ∈ Z_q^{ℓ×ρ}
  η_k = â_k + Σ_i θ_{i,k} a_i
  μ = H(α̂^0_{j,k} + Σ_i θ_{i,k} α^0_{j,i})
                       ---- ã, η, μ ---->                Finish: θ = transcript(…, ã)
                                                          d̃_j = γ_j + β_j ã_j
                                                          check μ against d̃, η, θ
                                                          output d_i = Σ_j g_j d̃_{j,i}
```

- **One OT per row.** Row $j$ is governed by the single OT $j$: its output key, a
  128-bit block from the extension and from the base OT alike, is expanded by
  `ExpandRow` (cSHAKE256 customised with the session identifier) into the ℓ + ρ field
  elements of the row. One choice bit therefore selects the whole row by
  construction, which is the $F_{EOTE}(Z_q^{ℓ+ρ}, ξ)$ model the DKLs23 proof assumes.
- **Gadget vector.** `DeriveGadget` computes $g$ on a standalone transcript from the
  session identifier, the two parties in their roles and ℓ, ξ: the common reference
  string of Protocol 5.2 (footnote a), fixed before any message is exchanged. No
  message, in particular no OT message, can influence it.
- **Consistency check.** $θ$ is extracted from the session transcript after $ã$ is
  appended to it. Bob recomputes $μ$ from his rows and compares it in constant time; a
  mismatch is an identifiable abort attributed to Alice, the only party who could
  have sent an inconsistent message.
- **Parameters.** $ρ = ⌈\log q / κ⌉ = 2$ as in DKLs23, with κ = 128 the
  computational security parameter. $ξ$ = `OTCount(log q)` is $\log q + 2s + 79$
  rounded up to a multiple of 128: 512 for 256-bit fields at the library's $s$ = 80.

## Issues addressed

- **A choice bit per block (reported 2026-11).** Earlier versions ran one OT per
  element of a row, ξ·(ℓ+ρ) OTs with Bob's choice bit repeated across the ℓ+ρ blocks
  of a row. The SoftSpokenOT consistency check only verifies a linear collapse of the
  receiver's choice vector and cannot check the repetition, so a malicious Bob could
  pick a different bit per block, have the honest Alice accept, and learn entries of
  both $α_j^0$ and $α_j^1$ of the same row, which $F_{RVOLE}$ cannot express. The same
  gap existed in `bbot`, where Bob programmed one POPF per block. Deriving every row
  from one OT output removes it.
- **Alice's input is not bound inside the rVOLE (reported 2026-11).** A corrupt Alice
  can send $ã_j = α_j^0 − α_j^1$ and $η = 0$; Bob accepts and the parties end with
  $c + d = 0$. This is the functionality as specified: $F_{RVOLE}$ lets Alice choose
  her input, and that message is the honest message for $a = 0$, $â = 0$. The check
  binds every row to the same input; binding that input to anything outside the rVOLE
  is the caller's job, and DKLs23 signing does it with the check equations of
  Protocol 3.6, $χ·R − Γ^u = d^u·G$ and $χ·pk − Γ^v = d^v·G$, which tie Alice's inputs
  to her nonce share and key share. No change was needed.
- **$ξ$ is too small in DKLs23 (Asharov26 §4.4, §5.3; DoernerRoy26 §1.3–1.5).** The
  gadget $g$ is public before the OTs run, and a malicious Alice can fix bits of $β$
  through selective failure on the $μ$ check as a function of $g$; DKLs23's
  $ξ = \log q + 2s = 416$ applied the leftover hash lemma as if $β$ were independent
  of $g$. DoernerRoy26 analyse the inner-product extractor under such seed-adaptive
  bit fixing, with the criterion $ε_c · 2^{-c} ≤ 2^{-s}$ for every number $c ≤ s$ of
  fixed bits, and find that 416 gives 69.8 bits at $s$ = 80 while $ξ = 454$ restores
  80 (Section 1.5). `OTCount` adds the largest overhead of their Table 1.5 at
  $s$ = 80 over the six field sizes it lists (79, at 128 bits; 38 would do at 256) and
  rounds up to the extension's granularity: 512 for 256-bit fields. The bound is
  therefore proven for 128, 192, 256, 384, 512 and 1024-bit fields; for any other
  size it is an extrapolation, since the overhead is not monotone in the field size.
  `bbot` previously used 416 and `softspoken` 512. Asharov26's Variant III bounds the
  same game with a looser union bound, Theorem B.17, which evaluates to 1792 at
  $s$ = 80 (the paper tabulates 1405 at $s$ = 60); DoernerRoy26's bound is tight and
  sufficient.
- **$θ$ must bind the OT transcript (Asharov26 §4.5).** In the endemic-OT hybrid a
  corrupt Alice who derives $θ$ from $ã$ alone can choose her OT outputs afterwards
  and cancel the check completely. Here $θ$ comes from the session transcript, and
  what matters is that Alice's OT outputs are a deterministic function of values fixed
  before $θ$ exists: in `softspoken` her outputs are $H(q_j, j)$ and $H(q_j ⊕ Δ, j)$
  with $q_j$ determined by her base-OT choice bits Δ, her seeds and Bob's columns, and
  the columns and check responses are in the transcript before $ã$ (the base OTs may
  run on another sub-context, as DKLs23 signing does, so $θ$ need not bind them); in
  `bbot` the transcript holds Alice's key-agreement message $m_S$ and all of Bob's
  POPFs, which fix her outputs. Any other value Alice uses for Bob's branch is an
  offset on $ã$, which the check already models.
- **$g$ fixed at the onset.** Earlier versions extracted $g$ from the session
  transcript at construction time, so it depended on whatever had been appended to
  that transcript before. `DeriveGadget` makes it a function of the session identifier
  alone: a $g$ that a party could grind through its messages would put a corrupt Alice
  in the game of Asharov26's Variant II, which the bound on $ξ$ above does not cover.
  DoernerRoy26's table assumes a uniform seed; the session identifier comes from a
  commit-then-reveal coin toss, which a corrupt party can only bias by aborting the
  setup, an identifiable abort per rejected candidate, so $k$ bits of bias cost about
  $2^k$ attributable aborts.
- **$ρ$.** Asharov26 (Claim B.8) show that $ρ = 1$ suffices whenever
  $\log q ≥ κ + 2\log ξ$. $ρ = 2$ is kept: it costs one column of $ã$ and does not
  affect security.
- **Row expansion shared by all sessions (reported 2026-12).** With 128-bit OT keys,
  an `ExpandRow` that hashed the key alone gave a corrupt Bob one test of a key guess
  that applied to every row of every session: from $ã_j$, his own row and $a_i·G$,
  which DKLs23 signing makes public, he computes $α_{j,i}·G$ for the row he did not
  receive, and a hit reveals $a$. The expansion is now customised with the session
  identifier, so a guess is tested against the rows of one session only: about
  $2^{128}/ξ$ guesses per session instead of $2^{128}/(ξ·N)$ over $N$ sessions.

## Differences from DKLs23 Protocol 5.2

- $ξ$ as above; DKLs23 has $ξ = \log q + 2s$ (its κ is the field size).
- $θ$ and $μ$ are extracted from the session transcript rather than from a random
  oracle applied to $ã$ alone, so they bind the OT exchange.
- The OT outputs are keys expanded into field elements rather than elements of
  $Z_q^{ℓ+ρ}$ drawn by the functionality; the rows are pseudorandom at the key's level.
- A failed check is an identifiable abort attributed to Alice; the paper only says
  "Bob aborts".

## References
<!-- paper[DKLs23]: docs/papers/2023-765_20231214_215030.pdf [Functionality 5.1; Protocol 5.2; Section 6, Claim 6.10] -->
- [DKLs23] Jack Doerner, Yashvanth Kondi, Eysa Lee, abhi shelat, "Threshold ECDSA in
  Three Rounds", IEEE S&P 2024, [eprint 2023/765](https://eprint.iacr.org/2023/765):
  the functionality (5.1), the protocol (5.2) and its proof (Section 6).
<!-- paper[Asharov26]: docs/papers/2026_976_20260517.pdf [Sections 4.4, 4.5, 5.3; Claim B.8] -->
- [Asharov26] Gilad Asharov, "Revisiting DKLs Threshold ECDSA: Enhanced OT-based VOLE
  and Two-Party Signing", [eprint 2026/976](https://eprint.iacr.org/2026/976): the
  analysis of DKLs23's $ξ$ (Sections 4.4, 5.3), the endemic-OT attack and its
  countermeasure (Section 4.5), and $ρ = 1$ (Claim B.8).
<!-- paper[DoernerRoy26]: docs/papers/2026_654_20260615.pdf [Sections 1.3, 1.4, 1.5; Table 1.5] -->
- [DoernerRoy26] Jack Doerner, Lawrence Roy, "Tighter Bounds for the Oblivious
  Bit-Fixing Inner Product Extractor on Biased Seeds",
  [eprint 2026/654](https://eprint.iacr.org/2026/654): the seed-adaptive bit-fixing
  bug in the DKLs OLE proof and the tight number of extra OTs that repairs it
  (Table 1.5, Section 1.5), which `OTCount` implements.
