# `ot`: 1-out-of-2 Oblivious Transfer

This package holds the types shared by the oblivious-transfer protocols of its
subpackages and the subpackages themselves:

- `base/mrr21`: the one-round-trip batched endemic base OT of McQuoid, Rosulek and
  Roy, from a tagged Diffie–Hellman key agreement and a programmable-once public
  function.
- `base/vsot`: the verified simplest OT of DKLs18 (Protocol 7), a six-round base OT
  with malicious security from a Diffie–Hellman key agreement and hash commitments.
- `extension/softspoken`: the maliciously secure random OT extension of KOS15
  Figure 10 with the SoftSpokenOT consistency check under Fiat–Shamir, built directly
  on the IKNP03 correlated extension over κ = 128 base OTs.

## Common types

- `Choices` is a packed little-endian bit vector of receiver choice bits.
- `Block` is the 128-bit unit of the protocols: a base-OT seed, a row of an extension,
  the correlation $Δ$, a random-OT output. Bit $i$ of a block is bit $i \bmod 8$ of byte
  $\lfloor i/8 \rfloor$, the convention of `Choices`. Its operations write into the
  receiver, which may alias any operand, and run in constant time: `Xor`, `And`,
  `AndBit`, `Not`, `Select` and `Equal` work on two 64-bit words with masks and no
  data-dependent branch. `SetBytes` and `UnmarshalCBOR` reject any width other than
  16 bytes; a block serialises to CBOR as a bare byte string.
- `TCCRHash` is the multi-instance tweakable circular correlation robust hash on blocks
  described below.
- `SenderOutput` holds both messages of every OT and `ReceiverOutput` the choice bits
  and the received messages, every message a `Block`. Both serialise to CBOR as maps
  whose messages are byte strings and reject any message whose width is not a block
  on decoding; the encodings hold the parties' secrets.

## Correlation robust hash

`TCCRHash` is the hash that turns the correlated rows of an OT extension into random OT
outputs, or labels of a garbled gate: in either case
the hash is applied to values of the form $w ⊕ R$ for a secret correlation $R$ (the
$Δ$ of the extension sender), and its outputs must look random even to a party who
chooses $w$, sees many outputs, and may even see outputs with $R$ XORed back in. (A
GGM tree that gives every child its own tweak fits the notion too; [GKWY20, §6.2]
instead derive both children from one key under XOR offsets with a non-tweakable
hash, which is a different construction. No GGM consumer exists in this repository.)

### Definition

The notion is the multi-instance tweakable circular correlation robustness (miTCCR) of
Guo, Katz, Wang, Weng and Yu [GKWWY20], the multi-instance form of the tweakable
circular correlation robustness (tccr) of Guo, Katz, Wang and Yu [GKWY20, Definition 3].
Let $H : \{0,1\}^{128} × \mathcal{T} → \{0,1\}^{128}$ be a hash function with tweak space
$\mathcal{T}$, built from an ideal primitive $P$ (a random oracle here; an ideal cipher
in [GKWWY20]). For keys $R_1, …, R_u ∈ \{0,1\}^{128}$ define the oracle

$$
\mathcal{O}^{\mathrm{miTCCR}}_{R_1, …, R_u}(v, w, i, b) = H(w ⊕ R_v,\, i) ⊕ b·R_v,
\qquad v ∈ [u],\ w ∈ \{0,1\}^{128},\ i ∈ \mathcal{T},\ b ∈ \{0,1\}.
$$

A distinguisher $D$ gets oracle access to $P$ and to either $\mathcal{O}^{\mathrm{miTCCR}}$
with independent $R_1, …, R_u$ drawn from a distribution of min-entropy at least $ρ$
(real world; uniform keys have $ρ = 128$) or to a uniformly random function
$f : [u] × \{0,1\}^{128} × \mathcal{T} × \{0,1\} → \{0,1\}^{128}$ (ideal world). $D$ never
queries both $(v, w, i, 0)$ and $(v, w, i, 1)$ for the same $(v, w, i)$, and over all
instances at most $μ$ of its oracle queries share any one tweak $i$. $H$ is
$(p, q, u, μ, ρ, ε)$-miTCCR [GKWWY20, Definition 3; Definition 6 for a random oracle in
place of the ideal cipher] if every $D$ making at most $p$ queries to $P$ and $q$ queries
to the second oracle has

$$
\mathrm{Adv}^{\mathrm{miTCCR}}_H(D) =
\Bigl|\Pr\bigl[D^{P,\,\mathcal{O}^{\mathrm{miTCCR}}} = 1\bigr] - \Pr\bigl[D^{P,\,f} = 1\bigr]\Bigr| ≤ ε .
$$

The number of instances $u$ is unbounded and does not appear in $ε$; what the notion
charges for is $μ$, the *tweak multiplicity*. The bit $b$ is what makes the notion
circular: the adversary may see $H(w ⊕ R, i) ⊕ R$, which is how a garbled gate or a
correlated OT reuses the correlation in the output. Tweakability, the index $i$, is what
the malicious OT extensions need so that two OTs with equal rows still get independent
outputs. The single-instance tccr of [GKWY20] is the case $u = 1$ without the
restriction on $μ$.

### Instantiation

The tweak is the pair $(S, j)$ of a 128-bit *instance identifier* $S$ and a
64-bit index $j$, and

$$
H\bigl(x, (S, j)\bigr) = \mathrm{SHA\text{-}256}\bigl(\texttt{"BRON-OT-MITCCR-"} \,\|\, S \,\|\, j \,\|\, x\bigr)[0{:}128],
$$

with $j$ encoded as 8 little-endian bytes. The input is 55 bytes, so every hash is one
SHA-256 compression. `NewTCCRHash(S)` fixes the instance, `Hash(out, x, j)` computes one
value and `HashPair(out, x, j)` the two values of one tweak, on a pair of blocks.

**Bound.** With SHA-256 modelled as a random oracle, $H$ is $(p, q, u, μ, ρ, ε)$-miTCCR
with

$$
ε = \frac{μ\,p}{2^{ρ}} + \frac{(μ-1)\,q}{2^{ρ+1}} ,
$$

which is [GKWWY20, Appendix B, Theorem 6], the bound for a random oracle
$\{0,1\}^{2L} → \{0,1\}^L$; the tweak here is the pair $(S, j)$ rather than one $L$-bit
string and the output is a 256-bit hash truncated to 128 bits, neither of which changes
the argument, since distinct tweaks are distinct inputs and a truncated uniform value is
uniform. The two terms are the paper's two bad events: one of the $p$ random-oracle
queries landing on $w ⊕ R_v$ under a tweak that at most $μ$ online queries share, and two
online queries of different instances under one tweak colliding on $w ⊕ R_v = w' ⊕ R_{v'}$.
The OT extension's $Δ$ is uniform, so $ρ = 128$; for half-gates garbling, where one bit of
$R$ is fixed, $ρ = 127$, which the theorem covers as stated. For comparison, the paper's
AES construction below has $ε = 2μp/2^ρ + (μ-1)q/2^ρ$ [GKWWY20, Theorem 2].

**The instance identifier.** $S$ is where the instance enters the tweak. Instances with different
$S$ share no tweak, so $μ$ is exactly the multiplicity inside one instance and does not
grow with the number of instances, and the second term of the bound, which needs two
instances under one tweak, vanishes; two uniform identifiers coincide with probability
$2^{-128}$. $S$ is public and must be uniform and fresh per instance, so that no party can
make an instance it takes part in reuse the tweaks of another; both parties must use the
same $S$. Extracting it from the session transcript gives all of that at once. [GKWWY20,
Section 5] obtain the same effect for garbling by numbering the gates of every circuit
from a uniform starting point chosen by the garbler, and bound the resulting multiplicity
in their Lemma 1; with a hash function the tweak need not be 128 bits, so concatenation
replaces the arithmetic and $μ$ is exact rather than probabilistic.

**Multiplicity in the protocols.** The extension sender hashes $q_j$ and $q_j ⊕ Δ$ under
the same index $j$, the receiver one of the two; a garbled gate hashes two labels per
gate. So $μ = 2$ with `HashPair` and $μ = 1$ otherwise, and
with $p ≤ 2^{100}$ random-oracle queries the advantage is below $2^{-27}$ for $μ = 2$.
Hashing a third value under an index raises $μ$ and weakens the bound linearly; a
caller that needs more outputs takes another index.

### Why not the AES construction

[GKWWY20] instantiate the notion from AES rather than a hash function, as the re-keyed
Matyas–Meyer–Oseas hash

$$
\widehat{\mathrm{MMO}}(x, i) = \mathrm{AES}_i\bigl(σ(x)\bigr) ⊕ σ(x),
\qquad σ(x_L \,\|\, x_R) = (x_R ⊕ x_L \,\|\, x_L),
$$

where the tweak is the AES-128 key and $σ$ is a linear orthomorphism, proven
$(p, q, μ, ε)$-miTCCR in the ideal-cipher model with
$ε ≤ 2μp/2^{128} + (μ − 1)q/2^{128}$. It was implemented and benchmarked for this
package and not kept, for the following reasons, with security first.

- **Model.** KOS15, SoftSpokenOT and DKLs23 prove their protocols with the hash as a
  random oracle. The SHA-256 instantiation is that object directly. The AES route adds
  the step that a tccr hash suffices for each protocol, which [GKWY20] prove for theirs
  and which would have to be redone for ours.
- **Margin of the idealisation.** The AES construction treats AES-128 as an ideal
  cipher under public keys, a known-key setting, and the keys of neighbouring tweaks
  are related. Full 10-round AES-128 has a published known-key distinguisher
  ([Gilbert, ASIACRYPT 2014](https://doi.org/10.1007/978-3-662-45611-8_11), about
  $2^{64}$ work) and chosen-key distinguishers on 9 rounds
  ([Fouque, Jean, Peyrin, CRYPTO 2013](https://doi.org/10.1007/978-3-642-40041-4_11)).
  None of them is known to break MMO-style hashing, but they show the real primitive
  departing from the model it is proven in, and the key schedule, AES-128's weakest
  component, is exactly what the construction feeds with structured values. SHA-256 as
  a random oracle has no comparable structural result; collision attacks reach 31 of
  its 64 steps.
- **Adversarial influence on the keys.** $S$ comes from the transcript, so a malicious
  party can grind its own messages to bias it, a few bits per $2^{k}$ tries. For SHA-256
  that only changes which inputs are hashed. For AES it moves the setting from known
  keys towards chosen keys, the weaker of the two models above.
- **Constant time on every platform.** The SHA-256 compression function has no
  data-dependent branch or memory access in any of Go's implementations. Go's AES is
  constant time only with hardware support; on riscv64 the secret $σ(x)$ would go
  through table lookups.
- **Performance.** In Go the AES construction needs an AES key schedule per tweak
  (`aes.NewCipher`, about 80 ns and one allocation), which dominates: on an Apple M4
  it costs 93 ns per hash, or 56 ns when the two hashes of one OT share the schedule,
  against 44 ns for SHA-256 with no allocation. The AES hash wins only on x86 CPUs
  without SHA-2 instructions (before Intel Ice Lake and AMD Zen), where SHA-256 is
  about twice as slow, or with a custom assembly key schedule; SHA-2 instructions are
  present on all arm64 and current x86 CPUs. The fixed-key alternative
  $\mathrm{TMMO}(x, i) = π(π(x) ⊕ i) ⊕ π(x)$ of [GKWY20, Section 7.4] costs 12 ns but
  was excluded on security grounds: its bound carries $pq$ and $q^2$ terms and
  degrades with the number of instances, which is the problem [GKWWY20] set out to fix.
- **Surface.** One standard primitive, no key schedule, no orthomorphism and no
  key-as-tweak subtlety.

## Composition

`mrr21` and `vsot` produce block seeds; `softspoken` consumes κ = 128 of them, run with
the roles reversed, and turns them into any number of 128-bit random OTs. The random
vector OLE of `mpc/rvole` runs on either `softspoken` or directly on `mrr21`, and DKLs23
signing has an instantiation on each. Every protocol runs on a two-party session and
binds its messages to the session transcript before deriving anything from it.

## References

Each subpackage README cites its papers. The hash cites:

<!-- paper[GKWWY20]: docs/papers/2019-1168.pdf [Section 4.1, Definition 3; Section 4.2, Theorem 2; Section 5, Lemma 1; Appendix B, Definition 6, Theorem 6] -->
- [GKWWY20] Chun Guo, Jonathan Katz, Xiao Wang, Chenkai Weng, Yu Yu, "Better Concrete
  Security for Half-Gates Garbling (in the Multi-Instance Setting)", CRYPTO 2020,
  [eprint 2019/1168](https://eprint.iacr.org/2019/1168): the miTCCR notion (Definition
  3), the random-oracle instantiation and its bound (Appendix B, Theorem 6), the
  re-keyed MMO construction and its bound (Theorem 2), the multi-instance attack on
  fixed-key hashing, and the random start point of the tweaks (Section 5).
<!-- paper[GKWY20]: docs/papers/2019-074.pdf [Definition 3; Section 7.3; Section 7.4, Theorem 6] -->
- [GKWY20] Chun Guo, Jonathan Katz, Xiao Wang, Yu Yu, "Efficient and Secure Multiparty
  Computation from Fixed-Key Block Ciphers", IEEE S&P 2020,
  [eprint 2019/074](https://eprint.iacr.org/2019/074): the single-instance (circular,
  tweakable) correlation robustness definitions, the orthomorphism $σ$, and the
  fixed-key constructions MMO and TMMO with their bounds.
