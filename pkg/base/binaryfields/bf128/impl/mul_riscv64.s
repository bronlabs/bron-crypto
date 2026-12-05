//go:build riscv64 && !purego

#include "textflag.h"

// func mulCLMUL(out, el, rhs *Element)
//
// Schoolbook 2x2 carry-less product of the 64-bit limbs with the Zbc CLMUL
// (low half) and CLMULH (high half) instructions, then reduction of the
// 256-bit result modulo X^128 + X^7 + X^2 + X + 1 using X^128 ≡ 0x87: fold
// the high 128 bits once (producing at most 7 bits above X^128) and fold
// those bits again.
TEXT ·mulCLMUL(SB), NOSPLIT, $0-24
	MOV out+0(FP), X5
	MOV el+8(FP), X6
	MOV rhs+16(FP), X7

	MOV 0(X6), X8             // el0
	MOV 8(X6), X9             // el1
	MOV 0(X7), X10            // rhs0
	MOV 8(X7), X11            // rhs1
	MOV $0x87, X12

	CLMUL  X10, X8, X13       // z0 = lo(el0 * rhs0)
	CLMULH X10, X8, X14       // z1 = hi(el0 * rhs0)
	CLMUL  X11, X9, X15       // z2 = lo(el1 * rhs1)
	CLMULH X11, X9, X16       // z3 = hi(el1 * rhs1)
	CLMUL  X11, X8, X17       // lo(el0 * rhs1)
	CLMULH X11, X8, X18       // hi(el0 * rhs1)
	CLMUL  X10, X9, X19       // lo(el1 * rhs0)
	CLMULH X10, X9, X20       // hi(el1 * rhs0)
	XOR    X19, X17           // m0
	XOR    X20, X18           // m1
	XOR    X17, X14           // z1 ^= m0
	XOR    X18, X15           // z2 ^= m1

	CLMUL  X12, X15, X17      // u0 = lo(z2 * 0x87)
	CLMULH X12, X15, X18      // u1 = hi(z2 * 0x87)
	CLMUL  X12, X16, X19      // v0 = lo(z3 * 0x87)
	CLMULH X12, X16, X20      // v1 = hi(z3 * 0x87), v1 < 2^7
	CLMUL  X12, X20, X21      // w0 = v1 * 0x87
	XOR    X17, X13
	XOR    X21, X13           // out0 = z0 ^ u0 ^ w0
	XOR    X18, X14
	XOR    X19, X14           // out1 = z1 ^ u1 ^ v0

	MOV X13, 0(X5)
	MOV X14, 8(X5)
	RET

// func sqrNCLMUL(out, el *Element, n int)
//
// out = el^(2^n). A squaring has no cross terms, so each round is four
// CLMUL/CLMULH for (el0^2, el1^2) followed by the same three-multiply
// reduction as above; the running value stays in X8, X9 across the n rounds.
TEXT ·sqrNCLMUL(SB), NOSPLIT, $0-24
	MOV out+0(FP), X5
	MOV el+8(FP), X6
	MOV n+16(FP), X7

	MOV 0(X6), X8             // el0
	MOV 8(X6), X9             // el1
	MOV $0x87, X12
	BEQZ X7, done

loop:
	CLMUL  X8, X8, X13        // z0 = lo(el0^2)
	CLMULH X8, X8, X14        // z1 = hi(el0^2)
	CLMUL  X9, X9, X15        // z2 = lo(el1^2)
	CLMULH X9, X9, X16        // z3 = hi(el1^2)
	CLMUL  X12, X15, X17      // u0 = lo(z2 * 0x87)
	CLMULH X12, X15, X18      // u1 = hi(z2 * 0x87)
	CLMUL  X12, X16, X19      // v0 = lo(z3 * 0x87)
	CLMULH X12, X16, X20      // v1 = hi(z3 * 0x87), v1 < 2^7
	CLMUL  X12, X20, X21      // w0 = v1 * 0x87
	XOR    X17, X13
	XOR    X21, X13, X8       // el0 = z0 ^ u0 ^ w0
	XOR    X18, X14
	XOR    X19, X14, X9       // el1 = z1 ^ u1 ^ v0
	ADD    $-1, X7
	BNEZ   X7, loop

done:
	MOV X8, 0(X5)
	MOV X9, 8(X5)
	RET

// func dotCLMUL(out, a, b *Element, n int)
//
// out = Σ a[i] * b[i]. Each term's eight CLMUL/CLMULH are XORed into the
// six accumulator words of the low, high and middle products, without the
// per-term reduction of mulCLMUL; after the loop the middle words are folded
// in once and the 256-bit sum reduced once.
TEXT ·dotCLMUL(SB), NOSPLIT, $0-32
	MOV out+0(FP), X5
	MOV a+8(FP), X6
	MOV b+16(FP), X7
	MOV n+24(FP), X22

	MOV $0x87, X12
	MOV $0, X13               // z0 = Σ lo(a0 * b0)
	MOV $0, X14               // z1 = Σ hi(a0 * b0)
	MOV $0, X15               // z2 = Σ lo(a1 * b1)
	MOV $0, X16               // z3 = Σ hi(a1 * b1)
	MOV $0, X23               // m0 = Σ lo(a0 * b1 ^ a1 * b0)
	MOV $0, X24               // m1 = Σ hi(a0 * b1 ^ a1 * b0)
	BEQZ X22, reduce

loop:
	MOV 0(X6), X8             // a0
	MOV 8(X6), X9             // a1
	MOV 0(X7), X10            // b0
	MOV 8(X7), X11            // b1
	CLMUL  X10, X8, X17
	XOR    X17, X13
	CLMULH X10, X8, X17
	XOR    X17, X14
	CLMUL  X11, X9, X17
	XOR    X17, X15
	CLMULH X11, X9, X17
	XOR    X17, X16
	CLMUL  X11, X8, X17
	XOR    X17, X23
	CLMULH X11, X8, X17
	XOR    X17, X24
	CLMUL  X10, X9, X17
	XOR    X17, X23
	CLMULH X10, X9, X17
	XOR    X17, X24
	ADD    $16, X6
	ADD    $16, X7
	ADD    $-1, X22
	BNEZ   X22, loop

reduce:
	XOR    X23, X14           // z1 ^= m0
	XOR    X24, X15           // z2 ^= m1
	CLMUL  X12, X15, X17      // u0 = lo(z2 * 0x87)
	CLMULH X12, X15, X18      // u1 = hi(z2 * 0x87)
	CLMUL  X12, X16, X19      // v0 = lo(z3 * 0x87)
	CLMULH X12, X16, X20      // v1 = hi(z3 * 0x87), v1 < 2^7
	CLMUL  X12, X20, X21      // w0 = v1 * 0x87
	XOR    X17, X13
	XOR    X21, X13           // out0 = z0 ^ u0 ^ w0
	XOR    X18, X14
	XOR    X19, X14           // out1 = z1 ^ u1 ^ v0

	MOV X13, 0(X5)
	MOV X14, 8(X5)
	RET
