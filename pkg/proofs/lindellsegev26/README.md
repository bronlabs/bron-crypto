# Lindell–Segev argument systems

The packages in this tree implement the zero-knowledge arguments of Lindell
and Segev, *Improving Lindell's Two-Party ECDSA*, on top of the Bulletproofs+
building blocks in `pkg/proofs/bpplus`, together with the Paillier-key
validity proof in `pkg/proofs/paillier/pailliern` that they rely on. This
page records which of them is a Σ-protocol and why the others are not; each
package README has the details.

| Package | Paper | Moves | Σ-protocol? | Exposed as |
|---|---|---|---|---|
| `bpplus/wip` | $\Pi_{\mathsf{wmIP}}$, Appendix F (Bulletproofs+ Fig. 1) | $2\log_2 n + 1$ | No: recursive, one challenge per halving | `Prover`/`Verifier` rounds, NI over a transcript |
| `bpplus/aggrange` | $\Pi_{\mathsf{PedRange}[\tau,m]}$, Appendix F (Bulletproofs+ Fig. 3) | $2(\log_2(\tau m) + 1) + 1$ | No: one reduction round in front of `wip` | `Prover`/`Verifier` rounds, NI over a transcript |
| `consistency` | the Σ-protocol inside $\Pi_{\mathsf{PaillierRange}[\tau,m]}$, Appendix C.2 | 3 | **Yes**: public coin, simulator, 2-special sound | `sigma.Protocol` |
| `paillierrange` | $\Pi_{\mathsf{PaillierRange}[\tau,m]}$, Appendix C.2 | $2(\mu + 1) + 1$, $\mu = \log_2(\tau m) + 2$ | No: `consistency` in parallel with `aggrange` | `Prover`/`Verifier` rounds, NI over a transcript |
| `pdl` | $\Pi_{\mathsf{PDL}[\tau,m]}$, Appendix C.3 | $2(\mu + 2) + 1$ | No: a three-move link, then `paillierrange`; the link is not sound alone | `Prover`/`Verifier` rounds, NI over a transcript |
| `paillier/pailliern` | GRSB19 $P_{\mathsf{paillier\text{-}N}}$, used per Appendix B | 2 | No: the verifier moves first and there is no fixed-challenge simulator | `Prover`/`Verifier` rounds, NI over a transcript |
| `paillierecdsa` | $\Pi_{\mathsf{PaillierECDSA}}$, Section 3 and Appendix D | 3 | **Yes**: public coin, simulator, 2-special sound for the paper's promise relation | `sigma.Protocol` |

The rules behind the table:

* A package implements `sigma.Protocol` only when it is three moves, public
  coin, has a simulator and is special-sound for the relation its README
  states. Two qualify. `consistency` proves on its own only the widened
  statement in its README, that the committed digits and the Paillier
  plaintext are the same small rationals; `paillierrange` is what turns them
  into integers in range. It is exported because the paper defines and
  analyses it as a Σ-protocol and `paillierrange` needs it. `paillierecdsa`
  is a Σ-protocol for a promise relation, the paper's Theorem 3.1, and is
  used on its own under Fiat–Shamir.
* `paillier/pailliern` is the Paillier-key validity proof the arguments
  assume: two messages, verifier first, answered with $N$-th roots. Its
  honest-verifier simulator chooses the challenge, and it is a proof of
  membership whose transcripts yield no witness, so it has neither the
  fixed-challenge simulator nor the special soundness that `sigma.Protocol`
  promises, even though it is public coin. It is honest-verifier zero
  knowledge only: the interactive prover takes $N$-th roots of whatever the
  verifier sends, which decrypts Paillier ciphertexts, so only the
  non-interactive variant is used.
* The three-move link inside `pdl` has a simulator too, but it is
  special-sound only for the same kind of rational statement, and as a proof
  of the PDL relation it accepts a false statement with probability $1/2$.
  Its soundness comes from the range argument (Claim C.8), so it is kept
  unexported; see the `pdl` README.
* Every multi-round argument uses `Prover`/`Verifier` with `Round1`,
  `Round2`, …, `RoundN`, `RoundFinal` on the prover side and `Round1`, …,
  `RoundN`, `Verify` on the verifier side, plus `ProveNonInteractively` and
  `VerifyNonInteractively` over a `transcripts.Transcript` (multi-round
  Fiat–Shamir). The paper applies Fiat–Shamir to these arguments and does
  not require them to be UC-secure; Fischlin's transform is reserved for the
  discrete-log proofs of knowledge in the two-party protocol itself.

The signing-phase proof $\Pi_{\mathsf{PaillierECDSA}}$ is the Σ-protocol in
`paillierecdsa`; the two-party signing protocol in
`pkg/mpc/signatures/ecdsa/lindell17/signing` attaches it, compiled with
Fiat–Shamir, to the encrypted partial signature and verifies it before
decrypting.

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Section 2, Appendices C and F] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028).
