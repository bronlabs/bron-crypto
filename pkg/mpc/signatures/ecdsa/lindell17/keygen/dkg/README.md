# lindell17/keygen/dkg

This package implements Lindell17 auxiliary-information distributed key
generation over an existing MSP-based ECDSA base shard, with the
key-generation proofs of Lindell and Segev. It runs over the complete
shareholder set but creates signing material only for qualified two-party
quorums.

The protocol is **one broadcast round**. Every participant samples a Paillier
key and broadcasts, in a single message,

* its Paillier public key $N$ with the GRSB19 proof that
  $\gcd(N, \varphi(N)) = 1$ (`pailliern`), and
* its integer-commitment parameters $(N_{\mathrm{ped}}, g, h)$ with the
  proof that $g \in \langle h \rangle$ (`prm`), under which the party will
  verify the partial-signature proofs of its peers when it signs as the
  primary, and
* for every component $x_r$ of its raw MSP share, ordered by absolute MSP row,
  the ciphertext $c_r = \mathrm{Enc}_N(x_r)$ with the Lindell–Segev PDL proof
  that $c_r$ encrypts the discrete logarithm of the public share component
  $Q_r = x_r G$ held in the base shard, with $x_r \in [0, 2^{\tau m})$ (`pdl`).

Each participant then verifies every broadcast, keeps the material of its
qualified peers and outputs its shard. There is no second message.

## Why one broadcast is enough

Lindell's key generation (Protocol 3.1 of his paper) has three messages, and
the 2026 paper keeps that structure while making every proof inside it
non-interactive. This package needs only one message, for four reasons that
are worth stating separately.

1. **The coin toss has already happened.** Protocol 3.1 is also a key
   agreement: $P_1$ commits to $Q_1$ before seeing $Q_2$ so that neither
   party can bias $Q$. That is why it has three messages. Here the key is
   already shared: the base shard fixes the MSP, the Feldman verification
   vector, the aggregate public key $Q$ and every shareholder's public share
   components $Q_r = x_r G$, and the base DKG already proved them. Messages
   one and two of Protocol 3.1 and the decommitment in message three have
   nothing left to carry. What remains is the Paillier material of message
   three.
2. **The proofs are non-interactive and publicly verifiable.** In Lindell17
   both the Paillier-key proof and the PDL proof were interactive, which is
   why the previous implementation ran pairwise rounds of challenges and
   responses, eight rounds in all. The 2026 paper replaces them by the GRSB19
   proof and by $\Pi_{\mathsf{PDL}}$, both made non-interactive with
   Fiat–Shamir, which the paper prescribes explicitly for these argument
   systems. A non-interactive proof is verified by anyone who can recompute
   its transcript, so one proof per statement serves every peer and no
   pairwise exchange remains.
3. **The thirds decomposition is gone.** Lindell's range proof has a factor-3
   slack, so the previous implementation split every component as
   $x_r = 3x'_r + x''_r$ with both halves in a narrower range, committed to
   the half points, opened the commitments, proved knowledge of both
   discrete logarithms, encrypted both halves and proved each half
   separately. That alone cost two broadcast rounds and doubled the
   ciphertexts. $\Pi_{\mathsf{PDL}}$ proves $x_r \in [0, 2^{\tau m})$ with no
   slack and $2^{\tau m} \ge q$, so the component is encrypted as it is and
   its public point is the base shard's own $Q_r$. There are no new points,
   no commitments and no discrete-log proofs.
4. **Nothing in a message depends on another party's message.** A
   participant's broadcast is a function of its own key, its own share and
   the session transcript, and the transcript is fixed before round one by
   the ratchet described below. All participants can therefore send at once,
   and verification is local. A second round would only be needed to agree
   on who failed, which this package, like the rest of the repository, leaves
   to the caller.

The paper itself does not describe a one-message key generation; it
preserves Protocol 3.1 and changes the proofs. The collapse to one broadcast
is a consequence of the base-shard setting, not a claim taken from the paper.

## Transcript ratchet

`NewParticipant` ratchets the session transcript before any message is
formed, so that every proof is bound to the complete public context:

1. a domain separator with the protocol name, the session identifier and the
   curve;
2. the sorted shareholder quorum;
3. the aggregate public key;
4. the Feldman verification vector;
5. for every shareholder in order, its identifier and its lifted public share
   components, which are the $Q_r$ the PDL statements refer to;
6. the Paillier range argument parameters, $2\tau m + 2$ curve generators
   derived from the transcript at that point, with $\tau = 128$ and $m$ such
   that $\tau m$ is the smallest power of two at least the bit length of $q$
   (`lindell17.RangeDigitBits`, `lindell17.RangeDigitCount`).

Each proof runs on a clone of that state extended with the prover's
identifier and, for a PDL proof, the MSP row; the proof packages then bind
their own parameters and statements. After round two every participant
absorbs, in shareholder order, every party's Paillier modulus,
integer-commitment parameters and ciphertexts, its own included, so that all
participants leave the session
transcript in the same state and later protocols on the same session are
bound to the DKG outcome.

## Verification

For every other participant, in order, the verifier

1. checks the message shape at the deserialisation boundary: the Paillier
   modulus and the integer-commitment modulus have the agreed length, the
   components carry exactly the sender's
   sorted MSP rows, every ciphertext is a unit under the sender's key and
   every proof is present (`Round1Broadcast.Validate`);
2. verifies the Paillier-key validity proof first, because the PDL argument
   assumes $\gcd(N, \varphi(N)) = 1$ and checks the other conditions on $N$
   itself: no prime factor below $2^{16}$ and $N > q \cdot 2^{\tau m + \kappa_s + 1}$;
3. verifies the proof of the integer-commitment parameters and checks that
   $N$ exceeds the bound the partial-signature proof needs for the sender's
   number of components (`lindell17.KeyBound`), so that a key that cannot
   sign is rejected at key generation;
4. verifies every PDL proof against the statement $(N, c_r, Q_r)$ with $Q_r$
   taken from the base shard, never from the message.

A failed verification is attributed to its sender with
`base.IdentifiableAbortPartyIDTag`. Every broadcast is verified, including
those of parties the verifier can never sign with, although only the
material of qualified peers is kept: the proofs are publicly verifiable and
every participant receives every broadcast, so verifying all of them makes
every honest participant reach the same verdict on the same inputs and able
to name the culprit, where verifying only one's own pairs would let the
protocol succeed for some honest parties and fail for others.

## Shard

The output is the base shard plus `AuxiliaryInfo`: the local Paillier secret
key, the local integer-commitment parameters, the local encrypted components
(the primary needs them to recompute the scaled key ciphertext of the
signing proof), and for each qualified peer its Paillier public key, its
integer-commitment parameters and its vector of encrypted raw MSP-share
components, one ciphertext per component. Each stored ciphertext is the
broadcast ciphertext itself; the previous implementation stored the
homomorphic recombination $3 c'_r \oplus c''_r$ of the two halves. The range
parameters are not stored: signing only needs the bound $2^{\tau m}$, which
it recomputes from the curve order (`lindell17.RangeBound`).

## Deviations from the paper

* The paper has $P_1$ generate its integer-commitment parameters and their
  proof once, at installation, and reuse them across keys and
  counterparties. Here every party generates fresh parameters in every DKG,
  proves them in its broadcast and drops the trapdoor. That costs one
  safe-prime modulus generation and one `prm` proof per party per DKG, in
  exchange for shards that carry everything signing needs.
* The parameters are not given a validity proof of their own modulus, and
  need none: hiding holds for any modulus once $g \in \langle h \rangle$ is
  proven, and binding holds because the verifier generated them.

## Operational requirements

- The session quorum must be the complete MSP shareholder set, even though
  auxiliary material is retained only for qualified two-party quorums.
- Production deployments must use a Paillier modulus of at least 3072 bits.
  `DefaultPaillierKeyLen` selects this value. All participants in one session
  must use the same key length; a broadcast with another modulus length is
  rejected.
- The caller-provided `io.Reader` must be a cryptographically secure random
  source. It supplies the Paillier key, the encryption nonces, the prover's
  masks and the verifier's batching coefficients.
- Signing requires the primary's modulus to exceed the partial-signature
  proof's bound for its $d$ encrypted components, about $2^{1059} \cdot d$ for
  a 256-bit curve and $2^{2357} \cdot d$ for P-521; the DKG checks it for
  every party. See the [signing documentation](../../signing/).

## Reference

<!-- paper: docs/papers/2026-3028_20261124_173727.pdf [Section 2; Appendix B, "Paillier-key validity proof"; Appendix C.3] -->
* Lindell, Segev. [Improving Lindell's Two-Party ECDSA](https://eprint.iacr.org/2026/3028).
<!-- paper: docs/papers/2017-552_20250327_155133.pdf [Protocol 3.1] -->
* Lindell. [Fast Secure Two-Party ECDSA Signing](https://eprint.iacr.org/2017/552), Protocol 3.1.
<!-- paper: docs/papers/grsb19.pdf [Section 3.2] -->
* Goldberg, Reyzin, Sagga, Baldimtsi. [Efficient Noninteractive Certification of RSA Moduli and Beyond](https://eprint.iacr.org/2018/057), Section 3.2.
