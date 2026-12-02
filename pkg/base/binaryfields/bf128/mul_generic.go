//go:build purego || (!amd64 && !arm64 && !riscv64)

package bf128

// hasCLMUL is false on this build: no carry-less multiply instructions are
// used, either because the architecture has no assembly path or because the
// purego build tag selected the portable implementation.
const hasCLMUL = false

func mul(out, el, rhs *FieldElement) {
	mulGeneric(out, el, rhs)
}

func sqrN(out, el *FieldElement, n int) {
	sqrNGeneric(out, el, n)
}
