package main

import (
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"math/big"
)

const (
	MontgomeryElementSuffix = "MontgomeryDomainFieldElement"
	SolinasElementSuffix    = "TightFieldElement"
	GenGoExt                = ".gen.go"
	FiatFilePrefix          = "fiat_"
	FiatPrefix              = "fiat"
)

type Mode string

const (
	MontgomeryMode Mode = "word-by-word-montgomery"
	SolinasMode    Mode = "unsaturated-solinas"
)

func main() {
	in := ReadInput()

	fiatFileName := GenerateFiat(in.GoPackage, in.GoType, in.Mode, in.Modulus)

	fiatElementType := FiatPrefix + in.GoType + MontgomeryElementSuffix
	if in.Mode == SolinasMode {
		fiatElementType = FiatPrefix + in.GoType + SolinasElementSuffix
	}
	fieldLimbs := FindLimbCount(in.GoPackage, fiatFileName, fiatElementType)

	fieldRootOfUnity, fieldModulus := ComputeRootOfUnity(in.Modulus)
	fieldBits := new(big.Int).Sub(fieldModulus, big.NewInt(1)).BitLen()
	fieldE := uint64(new(big.Int).Sub(fieldModulus, big.NewInt(1)).TrailingZeroBits())
	fieldProgenitorExp := new(big.Int).Rsh(fieldModulus, uint(fieldE+1))

	fieldFileName := cases.Lower(language.English).String(in.GoType) + GenGoExt
	GenerateFieldType(&in, fieldFileName, fieldE, fieldLimbs, uint64(fieldBits), fieldRootOfUnity, fieldProgenitorExp, fieldModulus)
}
