# `rvole_softspoken`: Random Vector OLE over SoftSpokenOT

This package instantiates the random vector OLE of `mpc/rvole` (DKLs23 Protocol 5.2)
with the SoftSpokenOT extension of `ot/extension/softspoken`: the $ξ$ random OTs of one
rVOLE are one `Extend(ξ)` of the extension over κ = 128 base OTs run earlier, and the
128-bit output of each OT is expanded by `rvole.ExpandRow` into the ℓ + ρ elements of
its row. It is the instantiation `dkls23/signing_softspoken` uses.

## Protocol

Bob is the extension receiver and holds the base-OT sender output; Alice is the
extension sender and holds the base-OT receiver output.

```
Alice (a ∈ Z_q^ℓ)                                        Bob
                                                         Round1: extension on random choice
                     <---- Round1P2P: extension ----       bits β, k_j the outputs; b = ⟨g, β⟩
Round2: extension on the message, consistency
  check (abort on failure); rows from the ξ
  output pairs; Multiply(a) → c
                     ---- Round2P2P: ã, η, μ ---->       Round3: check μ, output d;
                                                           base.ErrAbort on failure
```

- `NewAlice(ctx, suite, baseOTReceiverOutput, prng)` and
  `NewBob(ctx, suite, baseOTSenderOutput, prng)` take the outputs of κ base OTs with
  128-bit messages, for example `ot/base/mrr21` run with the roles reversed. Run fresh base
  OTs for each participant pair and use each role's output for exactly one
  participant; Alice's base-OT choice bits Δ are fixed before the extension runs.
- `Round1P2P` carries the extension's columns and check responses, 128 columns of
  $ξ + 128$ bits plus the responses, about 12 KiB at $ξ$ = 512. `Round2P2P` carries
  $ã ∈ Z_q^{ξ×(ℓ+ρ)}$, $η ∈ Z_q^ρ$ and the digest $μ$, 64 KiB at ℓ = 2.

## Security notes

- **One OT per row.** Every row is expanded from the single 128-bit output of its OT, so
  a malicious Bob can no longer choose a different choice bit per block of a row; see
  the reported issue in
  `mpc/rvole/README.md`.
- **Transcript.** The extension appends its columns and check responses to the session
  transcript before the rVOLE appends $ã$ and extracts $θ$. The base OTs may have run
  on another sub-context, as they do in DKLs23 signing, so $θ$ does not necessarily
  bind them; it does not need to, since Alice's outputs are a deterministic function
  of her base-OT choice bits Δ, her seeds and Bob's columns, all fixed before $θ$
  (Asharov26, Section 4.5). The Fiat–Shamir challenge of the extension's check is
  bound to the columns the same way.

The parameters, the issues addressed and the references are in `mpc/rvole/README.md`;
the extension and its references in `ot/extension/softspoken/README.md`.
