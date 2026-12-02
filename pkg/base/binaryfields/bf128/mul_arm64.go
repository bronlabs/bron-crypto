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
