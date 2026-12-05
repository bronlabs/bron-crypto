# bf128 — GF(2^128) Binary Extension Field

This package implements arithmetic over the binary extension field GF(2^128), constructed as:

```
GF(2)[X] / (X^128 + X^7 + X^2 + X + 1)
```

The irreducible polynomial `f(X) = X^128 + X^7 + X^2 + X + 1` is sourced from Table A.1 of *Guide to Elliptic Curve Cryptography* (Hankerson, Menezes, Vanstone).

## Field properties

| Property | Value |
|---|---|
| Order | 2^128 |
| Characteristic | 2 |
| Extension degree over GF(2) | 128 |
| Irreducible polynomial | X^128 + X^7 + X^2 + X + 1 |

Because the characteristic is 2:

- **Addition = Subtraction = XOR.** Every element is its own additive inverse.
- **Negation is the identity function.** `-a = a` for all `a`.

## Internal representation

A field element is stored as `[2]uint64` in little-endian limb order:

- `el[0]` holds bits 0–63 (coefficients of X^0 through X^63)
- `el[1]` holds bits 64–127 (coefficients of X^64 through X^127)

Bit `i` within the limbs is the coefficient of X^i in the polynomial representation.

The arithmetic lives in the `impl` subpackage: `impl.Element` holds the two limbs with the in-place, allocation-free API of `algebra/impl` (`Set`, `Add`, `Mul`, `Inv`, `Select`, `Equal`, …) and little-endian byte encodings, plus `DotProduct`, which sums products with a single reduction for the universal hashes of the OT extensions. `FieldElement` wraps it through the field traits of `curves/impl/traits`, as the curve fields wrap their low-level types, and overrides only what this package pins: the big-endian serialisation and component order described below, `String`, the nil-tolerant `Equal` and `ErrDivisionByZero`.

## Serialisation

### Bytes (16-byte encoding)

`Bytes()` and `FromBytes()` use big-endian byte order: the first byte contains the most significant bits (coefficients of X^127 down to X^120).

### Component bytes (128-element bit encoding)

`ComponentsBytes()` and `FromComponentsBytes()` represent the element as 128 individual GF(2) coefficients in **big-endian** order:

- Component 0 is the coefficient of X^127 (MSB)
- Component 127 is the coefficient of X^0 (LSB)
- Each component is a single byte: `0x00` or `0x01`

For example, the element `5` (binary `101`) has components:

```
components[0..124] = 0
components[125]    = 1   (coefficient of X^2)
components[126]    = 0   (coefficient of X^1)
components[127]    = 1   (coefficient of X^0)
```

## Arithmetic operations

| Operation | Method | Notes |
|---|---|---|
| Addition | `Add` | Bitwise XOR |
| Subtraction | `Sub` | Same as `Add` (char 2) |
| Negation | `Neg` | Identity function (char 2) |
| Multiplication | `Mul` | Carry-less multiply instructions when available, else shift-and-XOR; modular reduction |
| Squaring | `Square` | Dedicated squaring: two carry-less multiplies, or bit spreading on the portable path |
| Inversion | `TryInv` | Fermat, `el^(2^128 − 2)`, by the Itoh–Tsujii addition chain; constant time |
| Division | `TryDiv` | Multiply by inverse |

Multiplication has two implementations that produce identical results:

- On amd64 (PCLMULQDQ), arm64 (PMULL) and riscv64 (Zbc `CLMUL`/`CLMULH`, Linux only) the 2×2 limb product is computed with the CPU's carry-less multiply instructions and reduced with two folds using X^128 ≡ X^7 + X^2 + X + 1. The path is selected at start-up from `golang.org/x/sys/cpu`; `GODEBUG=cpu.pclmulqdq=off`, `cpu.pmull=off` or `cpu.zbc=off` disables it, and the `purego` build tag leaves it out entirely.
- Otherwise the portable shift-and-XOR algorithm from Section 2.3 of *Guide to Elliptic Curve Cryptography* runs, with stacked modular reduction per Algorithm 2.40 / Figure 2.9.

Both paths are constant time: the portable one is branch-free on the operand bits, and the instructions have data-independent latency on mainstream cores (on RISC-V this is the Zkt guarantee).

Squaring has no cross terms, so `Square` and the repeated squarings inside inversion use a dedicated routine: two carry-less multiplies per squaring on the hardware path, kept in registers across a run of squarings, and bit spreading (bit `j` to bit `2j`) on the portable path.

Inversion computes `el^(2^128 − 2)` with the Itoh–Tsujii addition chain `1, 2, 3, 6, 7, 14, 28, 56, 63, 126, 127` for exponents of the form `2^k − 1`: 127 squarings and 10 multiplications. Every step is branch-free, so inversion runs in constant time on both paths; only the rejection of zero branches on the operand.

## Usage

```go
f := bf128.NewField()

// Random element
a, _ := f.Random(prng)

// Arithmetic
b, _ := f.RandomNonZero(prng)
sum := a.Add(b)
product := a.Mul(b)
inverse, _ := b.TryInv()

// Serialisation
bytes := a.Bytes()               // 16-byte big-endian
components := a.ComponentsBytes() // 128 single-byte GF(2) coefficients

// Reconstruction
a2, _ := f.FromBytes(bytes)
a3, _ := f.FromComponentsBytes(components)
```
