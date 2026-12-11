# `rvole_bbot`: Random Vector OLE over Batched Base OTs

This package instantiates the random vector OLE of `mpc/rvole` (DKLs23 Protocol 5.2)
with base OTs alone: the $ξ$ random OTs of one rVOLE are one batch of the endemic OT of
`ot/base/ecbbot` with one block each, and the scalar output of each OT is expanded by
`rvole.ExpandRow` into the ℓ + ρ elements of its row. It is the instantiation
`dkls23/signing_bbot` uses.

## Protocol

```
Alice (a ∈ Z_q^ℓ)                                        Bob
Round1: base-OT sender message m_S
                     ---- Round1P2P ---->                Round2: β ∈ {0,1}^ξ random, one POPF
                     <---- Round2P2P ----                  programmed per OT; k_j; b = ⟨g, β⟩
Round3: both keys k_j^0, k_j^1 per OT, rows,
  Multiply(a) → c
                     ---- Round3P2P: ã, η, μ ---->       Round4: check μ, output d;
                                                           base.ErrAbort on failure
```

- `NewAlice(ctx, suite, prng)` and `NewBob(ctx, suite, prng)` need no setup: the base OT
  participants are created inside, for $ξ$ OTs with one block each.
- `Round2P2P` carries one POPF (two group elements) per OT, `Round3P2P` carries
  $ã ∈ Z_q^{ξ×(ℓ+ρ)}$, $η ∈ Z_q^ρ$ and the digest $μ$. Each party evaluates $ξ$ = 512
  POPFs, which dominates the cost.

## Security notes

- **One OT per row.** Bob programs one POPF per row, so he can no longer choose a
  different choice bit per block of a row; see the reported issue in
  `mpc/rvole/README.md`.
- **Transcript.** The base OT appends Alice's key-agreement message $m_S$ to the session
  transcript before the rVOLE appends $ã$ and extracts $θ$. Alice's OT outputs are
  determined by the secret behind $m_S$ and Bob's POPFs, so they are fixed before
  $θ$ exists (Asharov26, Section 4.5).

The parameters, the issues addressed and the references are in `mpc/rvole/README.md`;
the base OT in `ot/base/ecbbot/README.md`.
