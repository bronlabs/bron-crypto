//go:build amd64 && !purego

#include "textflag.h"

// func mulCLMUL(out, el, rhs *Element)
//
// Schoolbook 2x2 carry-less product of the 64-bit limbs, then reduction of
// the 256-bit result modulo X^128 + X^7 + X^2 + X + 1 using X^128 ≡ 0x87:
// fold the high 128 bits once (producing at most 7 bits above X^128) and
// fold those bits again. Requires SSE2 and PCLMULQDQ.
TEXT ·mulCLMUL(SB), NOSPLIT, $0-24
	MOVQ el+8(FP), AX
	MOVQ rhs+16(FP), BX
	MOVQ out+0(FP), CX

	MOVOU (AX), X0            // X0 = (el0, el1)
	MOVOU (BX), X1            // X1 = (rhs0, rhs1)
	MOVQ  $0x87, DX
	MOVQ  DX, X7
	PSHUFD $0x44, X7, X7      // X7 = (0x87, 0x87)

	MOVOU X0, X2
	MOVOU X0, X3
	MOVOU X0, X4
	PCLMULQDQ $0x00, X1, X0   // X0 = el0 * rhs0            (low product)
	PCLMULQDQ $0x11, X1, X2   // X2 = el1 * rhs1            (high product)
	PCLMULQDQ $0x10, X1, X3   // X3 = el0 * rhs1
	PCLMULQDQ $0x01, X1, X4   // X4 = el1 * rhs0
	PXOR  X4, X3              // X3 = middle product (m0, m1)
	MOVOU X3, X4
	PSLLO $8, X3              // X3 = (0, m0)
	PSRLO $8, X4              // X4 = (m1, 0)
	PXOR  X3, X0              // X0 = (z0, z1)
	PXOR  X4, X2              // X2 = (z2, z3)

	MOVOU X2, X3
	PCLMULQDQ $0x00, X7, X2   // X2 = z2 * 0x87 = (u0, u1)
	PCLMULQDQ $0x11, X7, X3   // X3 = z3 * 0x87 = (v0, v1), v1 < 2^7
	MOVOU X3, X4
	PCLMULQDQ $0x11, X7, X4   // X4 = v1 * 0x87 = (w0, 0)
	PSLLO $8, X3              // X3 = (0, v0)
	PXOR  X2, X0
	PXOR  X3, X0
	PXOR  X4, X0              // X0 = (z0^u0^w0, z1^u1^v0)

	MOVOU X0, (CX)
	RET

// func sqrNCLMUL(out, el *Element, n int)
//
// out = el^(2^n). A squaring has no cross terms, so each round is two
// PCLMULQDQs for (el0^2, el1^2) followed by the same three-multiply
// reduction as above; the running value stays in X0 across the n rounds.
TEXT ·sqrNCLMUL(SB), NOSPLIT, $0-24
	MOVQ out+0(FP), CX
	MOVQ el+8(FP), AX
	MOVQ n+16(FP), DX

	MOVOU (AX), X0            // X0 = (el0, el1)
	MOVQ  $0x87, BX
	MOVQ  BX, X7
	PSHUFD $0x44, X7, X7      // X7 = (0x87, 0x87)
	TESTQ DX, DX
	JZ    done

loop:
	MOVOU X0, X2
	PCLMULQDQ $0x00, X0, X0   // X0 = el0^2 = (z0, z1)
	PCLMULQDQ $0x11, X2, X2   // X2 = el1^2 = (z2, z3)
	MOVOU X2, X3
	PCLMULQDQ $0x00, X7, X2   // X2 = z2 * 0x87 = (u0, u1)
	PCLMULQDQ $0x11, X7, X3   // X3 = z3 * 0x87 = (v0, v1), v1 < 2^7
	MOVOU X3, X4
	PCLMULQDQ $0x11, X7, X4   // X4 = v1 * 0x87 = (w0, 0)
	PSLLO $8, X3              // X3 = (0, v0)
	PXOR  X2, X0
	PXOR  X3, X0
	PXOR  X4, X0              // X0 = (z0^u0^w0, z1^u1^v0)
	DECQ  DX
	JNZ   loop

done:
	MOVOU X0, (CX)
	RET

// func dotCLMUL(out, a, b *Element, n int)
//
// out = Σ a[i] * b[i]. Each term's four PCLMULQDQs are XORed into three
// accumulators, the low product, the high product and the middle product,
// without the per-term shifts and reduction of mulCLMUL; after the loop the
// middle accumulator is split once and the 256-bit sum reduced once.
TEXT ·dotCLMUL(SB), NOSPLIT, $0-32
	MOVQ out+0(FP), CX
	MOVQ a+8(FP), AX
	MOVQ b+16(FP), BX
	MOVQ n+24(FP), DX

	MOVQ   $0x87, SI
	MOVQ   SI, X7
	PSHUFD $0x44, X7, X7      // X7 = (0x87, 0x87)
	PXOR   X8, X8             // X8 = Σ a0 * b0
	PXOR   X9, X9             // X9 = Σ a1 * b1
	PXOR   X10, X10           // X10 = Σ (a0 * b1 ^ a1 * b0)
	TESTQ  DX, DX
	JZ     reduce

loop:
	MOVOU (AX), X0            // X0 = (a0, a1)
	MOVOU (BX), X1            // X1 = (b0, b1)
	MOVOU X0, X2
	MOVOU X0, X3
	MOVOU X0, X4
	PCLMULQDQ $0x00, X1, X0   // X0 = a0 * b0
	PCLMULQDQ $0x11, X1, X2   // X2 = a1 * b1
	PCLMULQDQ $0x10, X1, X3   // X3 = a0 * b1
	PCLMULQDQ $0x01, X1, X4   // X4 = a1 * b0
	PXOR  X0, X8
	PXOR  X2, X9
	PXOR  X3, X10
	PXOR  X4, X10
	ADDQ  $16, AX
	ADDQ  $16, BX
	DECQ  DX
	JNZ   loop

reduce:
	MOVOU X10, X4
	PSLLO $8, X10             // X10 = (0, m0)
	PSRLO $8, X4              // X4 = (m1, 0)
	PXOR  X10, X8             // X8 = (z0, z1)
	PXOR  X4, X9              // X9 = (z2, z3)

	MOVOU X9, X3
	PCLMULQDQ $0x00, X7, X9   // X9 = z2 * 0x87 = (u0, u1)
	PCLMULQDQ $0x11, X7, X3   // X3 = z3 * 0x87 = (v0, v1), v1 < 2^7
	MOVOU X3, X4
	PCLMULQDQ $0x11, X7, X4   // X4 = v1 * 0x87 = (w0, 0)
	PSLLO $8, X3              // X3 = (0, v0)
	PXOR  X9, X8
	PXOR  X3, X8
	PXOR  X4, X8              // X8 = (z0^u0^w0, z1^u1^v0)

	MOVOU X8, (CX)
	RET
