//go:build amd64 && !purego

package bf128

import "golang.org/x/sys/cpu"

// hasCLMUL reports whether the CPU provides PCLMULQDQ, which mulCLMUL is
// built on. GODEBUG=cpu.pclmulqdq=off clears it.
var hasCLMUL = cpu.X86.HasPCLMULQDQ

// mulCLMUL sets out to el * rhs with PCLMULQDQ; see mul_amd64.s. out may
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
