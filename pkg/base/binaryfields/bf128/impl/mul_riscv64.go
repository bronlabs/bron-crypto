//go:build riscv64 && !purego

package impl

import "golang.org/x/sys/cpu"

// hasCLMUL reports whether the CPU provides the Zbc extension (CLMUL and
// CLMULH), which the kernels are built on. It is detected on Linux only.
// GODEBUG=cpu.zbc=off clears it.
var hasCLMUL = cpu.RISCV64.HasZbc

// mulCLMUL sets out to el * rhs with CLMUL/CLMULH; see mul_riscv64.s. out may
// alias el or rhs.
//
//go:noescape
func mulCLMUL(out, el, rhs *Element)

func mul(out, el, rhs *Element) {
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
func sqrNCLMUL(out, el *Element, n int)

func sqrN(out, el *Element, n int) {
	if hasCLMUL {
		sqrNCLMUL(out, el, n)
		return
	}
	sqrNGeneric(out, el, n)
}

// dotCLMUL sets out to the sum of the n products a[i] * b[i] with CLMUL/CLMULH,
// accumulating the unreduced products and reducing once; see mul_riscv64.s.
// out may be one of the elements.
//
//go:noescape
func dotCLMUL(out, a, b *Element, n int)

func dot(out *Element, a, b []Element) {
	if hasCLMUL && len(a) > 0 {
		dotCLMUL(out, &a[0], &b[0], len(a))
		return
	}
	dotGeneric(out, a, b)
}
