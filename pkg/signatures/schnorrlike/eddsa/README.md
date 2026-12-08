# eddsa

Pure EdDSA (RFC 8032) as a `schnorrlike` variant, with the `Ed25519` and `Ed448` suites.

Both suites share the EdDSA structure: a seed is hashed into a pruned secret scalar `s` and a prefix,
the nonce is `r = H(dom || prefix || M) mod L`, the challenge is `k = H(dom || R || A || M) mod L`,
the response is `S = r + k s mod L`, and the signature is `R || S` with `S` little-endian.
Verification checks `[S]B = R + [k]A` with `R` and `A` required to lie in the prime-order subgroup.

The suites differ only in parameters:

| | Ed25519 (Section 5.1) | Ed448 (Section 5.2) |
|---|---|---|
| H | SHA-512 | SHAKE256 with 114-byte output |
| seed, point and `S` size | 32 bytes | 57 bytes (`S` is 56 bytes plus a zero byte) |
| dom | none | `dom4(0, context) = "SigEd448" \|\| 0x00 \|\| len(context) \|\| context` |
| scalar pruning | `edwards25519.ScalarField.FromClampedBytes` | `edwards448.ScalarField.FromClampedBytes` |

`eddsa.PrivateKey` extends `schnorrlike.PrivateKey` and comes in two forms. A seeded key, the key generator's
default and the only output of `GenerateWithSeed`, carries the seed and the prefix (nonce key): signing with it is
deterministic, reproduces the RFC 8032 signatures, and the key serialises as its seed alone. A scalar key
(`NewPrivateKey`, `NewPrivateKeyFromSchnorrKey`, or `Generate` with `WithScalarKeys`) has neither: the prefix is
replaced by `H(s || rho)[:b/8]`, where `s` is the secret scalar and `rho` is fresh randomness from the scheme's PRNG,
which yields a randomised signature of the same shape that any EdDSA verifier accepts while a weak PRNG only degrades
to deterministic nonces, and the key serialises as scalar and public key. Neither Ed25519ctx nor the prehashed variants are implemented.

The variant has no parity constraints, so it is MPC-friendly as is.

## Reference

RFC 8032, Sections 5.1, 5.2, 7.1 and 7.4 (test vectors).
