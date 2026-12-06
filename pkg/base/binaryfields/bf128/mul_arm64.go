//go:build arm64 && !purego

package bf128

import "golang.org/x/sys/cpu"

// hasCLMUL reports whether the CPU provides the PMULL instructions, which
// mulCLMUL is built on. GODEBUG=cpu.pmull=off clears it.
var hasCLMUL = cpu.ARM64.HasPMULL

// mulCLMUL sets out to el * rhs with PMULL/PMULL2; see mul_arm64.s. out may
// alias el or rhs.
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

// sqrNCLMUL sets out to el^(2^n) with PMULL/PMULL2, keeping the running value in
// registers across the n squarings; see mul_arm64.s. out may alias el.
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
