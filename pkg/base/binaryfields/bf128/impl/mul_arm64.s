//go:build arm64 && !purego

#include "textflag.h"

// func mulCLMUL(out, el, rhs *Element)
//
// Schoolbook 2x2 carry-less product of the 64-bit limbs, then reduction of
// the 256-bit result modulo X^128 + X^7 + X^2 + X + 1 using X^128 ≡ 0x87:
// fold the high 128 bits once (producing at most 7 bits above X^128) and
// fold those bits again. Go's VEXT $8, Va, Vb, Vd sets Vd = (Vb.D[1], Va.D[0])
// (the ARM EXT operand order reversed).
TEXT ·mulCLMUL(SB), NOSPLIT, $0-24
	MOVD out+0(FP), R0
	MOVD el+8(FP), R1
	MOVD rhs+16(FP), R2

	VLD1 (R1), [V0.D2]                // V0 = (el0, el1)
	VLD1 (R2), [V1.D2]                // V1 = (rhs0, rhs1)
	MOVD $0x87, R3
	VMOV R3, V7.D[0]
	VMOV R3, V7.D[1]                  // V7 = (0x87, 0x87)
	VEOR V8.B16, V8.B16, V8.B16       // V8 = 0

	VEXT    $8, V1.B16, V1.B16, V2.B16 // V2 = (rhs1, rhs0)
	VPMULL  V0.D1, V1.D1, V3.Q1       // V3 = el0 * rhs0        (low product)
	VPMULL2 V0.D2, V1.D2, V4.Q1       // V4 = el1 * rhs1        (high product)
	VPMULL  V0.D1, V2.D1, V5.Q1       // V5 = el0 * rhs1
	VPMULL2 V0.D2, V2.D2, V6.Q1       // V6 = el1 * rhs0
	VEOR    V6.B16, V5.B16, V5.B16    // V5 = middle product (m0, m1)
	VEXT    $8, V5.B16, V8.B16, V6.B16 // V6 = (0, m0)
	VEXT    $8, V8.B16, V5.B16, V5.B16 // V5 = (m1, 0)
	VEOR    V6.B16, V3.B16, V3.B16    // V3 = (z0, z1)
	VEOR    V5.B16, V4.B16, V4.B16    // V4 = (z2, z3)

	VPMULL  V4.D1, V7.D1, V5.Q1       // V5 = z2 * 0x87 = (u0, u1)
	VPMULL2 V4.D2, V7.D2, V6.Q1       // V6 = z3 * 0x87 = (v0, v1), v1 < 2^7
	VPMULL2 V6.D2, V7.D2, V2.Q1       // V2 = v1 * 0x87 = (w0, 0)
	VEXT    $8, V6.B16, V8.B16, V6.B16 // V6 = (0, v0)
	VEOR    V5.B16, V3.B16, V3.B16
	VEOR    V6.B16, V3.B16, V3.B16
	VEOR    V2.B16, V3.B16, V3.B16    // V3 = (z0^u0^w0, z1^u1^v0)

	VST1 [V3.D2], (R0)
	RET

// func sqrNCLMUL(out, el *Element, n int)
//
// out = el^(2^n). A squaring has no cross terms, so each round is two PMULLs
// for (el0^2, el1^2) followed by the same three-multiply reduction as above;
// the running value stays in V3 across the n rounds.
TEXT ·sqrNCLMUL(SB), NOSPLIT, $0-24
	MOVD out+0(FP), R0
	MOVD el+8(FP), R1
	MOVD n+16(FP), R4

	VLD1 (R1), [V3.D2]                // V3 = (el0, el1)
	MOVD $0x87, R3
	VMOV R3, V7.D[0]
	VMOV R3, V7.D[1]                  // V7 = (0x87, 0x87)
	VEOR V8.B16, V8.B16, V8.B16       // V8 = 0
	CBZ  R4, done

loop:
	VPMULL  V3.D1, V3.D1, V0.Q1       // V0 = el0^2 = (z0, z1)
	VPMULL2 V3.D2, V3.D2, V4.Q1       // V4 = el1^2 = (z2, z3)
	VPMULL  V4.D1, V7.D1, V5.Q1       // V5 = z2 * 0x87 = (u0, u1)
	VPMULL2 V4.D2, V7.D2, V6.Q1       // V6 = z3 * 0x87 = (v0, v1), v1 < 2^7
	VPMULL2 V6.D2, V7.D2, V2.Q1       // V2 = v1 * 0x87 = (w0, 0)
	VEXT    $8, V6.B16, V8.B16, V6.B16 // V6 = (0, v0)
	VEOR    V5.B16, V0.B16, V3.B16
	VEOR    V6.B16, V3.B16, V3.B16
	VEOR    V2.B16, V3.B16, V3.B16    // V3 = (z0^u0^w0, z1^u1^v0)
	SUB     $1, R4, R4
	CBNZ    R4, loop

done:
	VST1 [V3.D2], (R0)
	RET

// func dotCLMUL(out, a, b *Element, n int)
//
// out = Σ a[i] * b[i]. Each term's four PMULLs are XORed into three
// accumulators, the low product, the high product and the middle product,
// without the per-term EXT splits and reduction of mulCLMUL; after the loop
// the middle accumulator is split once and the 256-bit sum reduced once.
TEXT ·dotCLMUL(SB), NOSPLIT, $0-32
	MOVD out+0(FP), R0
	MOVD a+8(FP), R1
	MOVD b+16(FP), R2
	MOVD n+24(FP), R4

	MOVD $0x87, R3
	VMOV R3, V7.D[0]
	VMOV R3, V7.D[1]                    // V7 = (0x87, 0x87)
	VEOR V8.B16, V8.B16, V8.B16         // V8 = 0
	VEOR V9.B16, V9.B16, V9.B16         // V9 = Σ a0 * b0
	VEOR V10.B16, V10.B16, V10.B16      // V10 = Σ a1 * b1
	VEOR V11.B16, V11.B16, V11.B16      // V11 = Σ (a0 * b1 ^ a1 * b0)
	CBZ  R4, reduce

loop:
	VLD1.P  16(R1), [V0.D2]             // V0 = (a0, a1), advance
	VLD1.P  16(R2), [V1.D2]             // V1 = (b0, b1), advance
	VEXT    $8, V1.B16, V1.B16, V2.B16  // V2 = (b1, b0)
	VPMULL  V0.D1, V1.D1, V3.Q1         // V3 = a0 * b0
	VPMULL2 V0.D2, V1.D2, V4.Q1         // V4 = a1 * b1
	VPMULL  V0.D1, V2.D1, V5.Q1         // V5 = a0 * b1
	VPMULL2 V0.D2, V2.D2, V6.Q1         // V6 = a1 * b0
	VEOR    V3.B16, V9.B16, V9.B16
	VEOR    V4.B16, V10.B16, V10.B16
	VEOR    V5.B16, V11.B16, V11.B16
	VEOR    V6.B16, V11.B16, V11.B16
	SUB     $1, R4, R4
	CBNZ    R4, loop

reduce:
	VEXT    $8, V11.B16, V8.B16, V6.B16 // V6 = (0, m0)
	VEXT    $8, V8.B16, V11.B16, V5.B16 // V5 = (m1, 0)
	VEOR    V6.B16, V9.B16, V3.B16      // V3 = (z0, z1)
	VEOR    V5.B16, V10.B16, V4.B16     // V4 = (z2, z3)

	VPMULL  V4.D1, V7.D1, V5.Q1         // V5 = z2 * 0x87 = (u0, u1)
	VPMULL2 V4.D2, V7.D2, V6.Q1         // V6 = z3 * 0x87 = (v0, v1), v1 < 2^7
	VPMULL2 V6.D2, V7.D2, V2.Q1         // V2 = v1 * 0x87 = (w0, 0)
	VEXT    $8, V6.B16, V8.B16, V6.B16  // V6 = (0, v0)
	VEOR    V5.B16, V3.B16, V3.B16
	VEOR    V6.B16, V3.B16, V3.B16
	VEOR    V2.B16, V3.B16, V3.B16      // V3 = (z0^u0^w0, z1^u1^v0)

	VST1 [V3.D2], (R0)
	RET
