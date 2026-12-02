//go:build riscv64 && !purego

package bf128

import "golang.org/x/sys/cpu"

// hasCLMUL reports whether the CPU provides the Zbc extension (CLMUL and
// CLMULH), which mulCLMUL is built on. It is detected on Linux only.
// GODEBUG=cpu.zbc=off clears it.
var hasCLMUL = cpu.RISCV64.HasZbc

// mulCLMUL sets out to el * rhs with CLMUL/CLMULH; see mul_riscv64.s. out
// may alias el or rhs.
//
//go:noescape
func mulCLMUL(out, el, rhs *FieldElement)

func mul(out, el, rhs *FieldElement) {
	if hasCLMUL {
		mulCLMUL(out, el, rhs)
		return
	}
	mulGeneric(out, el, rhs)
}

// sqrNCLMUL sets out to el^(2^n) with CLMUL/CLMULH, keeping the running value in
// registers across the n squarings; see mul_riscv64.s. out may alias el.
//
//go:noescape
func sqrNCLMUL(out, el *FieldElement, n int)

func sqrN(out, el *FieldElement, n int) {
	if hasCLMUL {
		sqrNCLMUL(out, el, n)
		return
	}
	sqrNGeneric(out, el, n)
}
