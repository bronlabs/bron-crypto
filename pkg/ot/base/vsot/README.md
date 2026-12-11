# `vsot`: Verified Simplest Oblivious Transfer

This package implements the Verified Simplest OT of Protocol 7 of
[DKLs18](https://eprint.iacr.org/2018/499), the Simplest OT of
[CO15](https://eprint.iacr.org/2015/267) run for a batch of L choice bits and followed
by a hash-commitment exchange that verifies both parties' outputs. It is a six-round
random OT secure against malicious parties up to selective failure: DKLs18 prove it
realises their Functionality 5, $F_{SF\text{-}OT}$, in which a corrupt sender may guess
one choice bit per batch and is caught, with an identifiable abort, whenever the guess
is wrong (Theorem D.1). It is the slower but stronger of the two base OTs of the `ot`
stack: where `mrr21` is endemic and one round trip, `vsot` is uniform in its outputs
(MR19, Definition 2.6) and both parties learn whether the other followed the protocol
before using any output. Its outputs seed the `softspoken` extension like those of
`mrr21`, whose Δ tolerates exactly that selective failure.

## Protocol

The batch is parameterised by the number of OTs L, a positive multiple of 8 at most
`MaxBatch` = 2¹⁶; the message length K is that of an `ot.Block`, 128 bits. Both
parties share a prime-order group G with generator G and scalar field $Z_q$, and H
is a hash with 256-bit output.

```
Sender                                               Receiver (choice bits ω_1..ω_L)
1. b <- Z_q*, B = b·G, π = PoK(b)   ---- B, π ---->   2. verify π; for i in [L]:
                                                        a_i <- Z_q*, A_i = a_i·G + ω_i·B
                                                        ρ_{ω_i,i} = KA(a_i·B, i‖ω_i)
3. for i in [L]:                    <---- A_1..A_L ----
     ρ_{0,i} = KA(b·A_i, i‖0)
     ρ_{1,i} = KA(b·(A_i − B), i‖1)
     ξ_i = H(H(ρ_{0,i})) ⊕ H(H(ρ_{1,i}))  ---- ξ ---->   4. ρ'_i = H(H(ρ_{ω_i,i})) ⊕ ω_i·ξ_i
5. check ρ'_i = H(H(ρ_{0,i}))         <---- ρ' ----
   output (ρ_{0,i}, ρ_{1,i})          ---- H(ρ_{0,i}), H(ρ_{1,i}) ---->   6. check H(ρ_{ω_i,i}) and ξ_i
                                                                             output ρ_{ω_i,i}
```

- **Rounds 1–3** are the Simplest OT: the sender's $B$ is reused across the batch and
  proven in zero knowledge with a Fiat–Shamir Schnorr proof on the session, the
  receiver's $A_i$ encodes its choice bit as $A_i = a_i·G + ω_i·B$, and the messages
  are derived from the Diffie–Hellman keys $a_i b·G$ (for $ω_i = 0$) and
  $a_i b·G − b·B$ (for $ω_i = 1$). The derivation $KA(·, i‖j)$ is HKDF-SHA256 over
  the encoding of the shared point, with the instance index and branch in the HKDF
  `info` and a salt extracted from the session transcript after $B$ and all $A_i$ are
  bound to it, the same key derivation as `mrr21`.
- **Rounds 3–6** are the verification: the sender commits to both messages of every OT
  through the double hash and reveals the XOR of the commitments, the receiver proves
  it knows the committed value of its branch by returning $H(H(ρ_{0,i}))$, which it can
  only compute from $ρ_{ω_i,i}$ and $ξ_i$, and the sender then opens both inner hashes
  so that the receiver can check its own message against the opening and the opening
  against $ξ_i$. A receiver that does not know its chosen message is caught; a sender
  that substitutes one message when forming $ξ_i$ is caught when that message is the
  receiver's branch and otherwise learns $ω_i$, the selective failure of
  $F_{SF\text{-}OT}$, once per batch since the sender's check is folded over all L OTs.
  Both checks are folded over the whole batch before deciding, with constant-time
  comparisons. $H$ is SHA-256 over a label, the key-agreement salt, the instance
  index and the data: the salt gives every session its own hash domain, so the
  published $H(ρ)$ of an unchosen 128-bit message is a single-target preimage problem
  rather than one shared across sessions.
- **Messages.** `Round1P2P` carries $B$ and its proof, `Round2P2P` the $A_i$,
  `Round3P2P` the $ξ_i$, `Round4P2P` the $ρ'_i$ and `Round5P2P` the two inner hashes
  of every OT. Each validates its contents, and its origin when the session runner
  calls `Validate` with the sender's identity (`network.ValidateIncomingMessages`);
  group elements are decoded into the prime-order group and the identity is rejected
  for $B$ and every $A_i$, and an $A_i$ equal to $B$, which would make $ρ_{1,i}$
  derivable by anyone, is an identifiable abort attributed to the receiver.
- **Aborts.** A failed check in round 5 is an identifiable abort attributed to the
  receiver, in round 6 to the sender.

### Outputs

The sender obtains a `ot.SenderOutput` with both messages of every OT at the end of
round 5, the receiver a `ot.ReceiverOutput` with its choice bits and chosen messages
at the end of round 6, so that neither party holds an output before the verification
that concerns it has passed. Messages are blocks derived by HKDF, so they can be used
directly as PRG seeds by the extension.

## Differences from the paper

- The protocol is run for a batch of L OTs with one $B$ and one proof, as DKLs18
  do for their base OTs; the receiver's $A_i$ are independent per OT.
- Messages are derived with HKDF-SHA256 and a transcript salt instead of a bare hash
  of the shared point, with the branch bit in the HKDF `info` next to the index, and
  the commitment hashes are SHA-256 with distinct labels, the transcript salt and the
  instance index; the paper's $H$ takes the shared point and a nonce only.
- Messages are 128-bit blocks (`ot.Block`), the computational level of the stack,
  where the paper's pads are $|q|$ bits.
- The proof of knowledge of $b$ is a Fiat–Shamir Schnorr proof, as the body of DKLs18
  permits; Appendix D notes that Fischlin's transform is what gives non-interactivity
  and straight-line extraction together, so the UC simulation of a corrupt sender
  relies on the random-oracle model with rewinding-free extraction not being needed
  for the OT itself, only for the proof's own analysis.
- The identity is rejected for $B$, $A_i$ and $A_i − B$, which changes the
  distributions by $1/|G|$.
- Aborts are identifiable and attributed to the party whose message failed.
- The encryption and decryption of chosen messages (steps 9 and 10 of Protocol 7)
  are left to the caller: as a base OT for extension only the random OT is needed.

## References
<!-- paper[DKLs18]: docs/papers/2018-499_20230720_134846.pdf [Protocol 7] -->
- [DKLs18] Jack Doerner, Yashvanth Kondi, Eysa Lee, abhi shelat, "Secure Two-party
  Threshold ECDSA from ECDSA Assumptions", IEEE S&P 2018,
  [eprint 2018/499](https://eprint.iacr.org/2018/499): the verified simplest OT
  (Protocol 7).
<!-- paper[CO15]: docs/papers/2015-267_20180529_135402.pdf [Section 3, Figure 1] -->
- [CO15] Tung Chou, Claudio Orlandi, "The Simplest Protocol for Oblivious Transfer",
  LATINCRYPT 2015, [eprint 2015/267](https://eprint.iacr.org/2015/267): the Simplest
  OT that rounds 1–3 run.
