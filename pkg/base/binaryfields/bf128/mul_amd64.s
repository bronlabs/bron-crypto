//go:build amd64 && !purego

#include "textflag.h"

// func mulCLMUL(out, el, rhs *FieldElement)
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

// func sqrNCLMUL(out, el *FieldElement, n int)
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
