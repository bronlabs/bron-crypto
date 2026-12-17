package main

import (
	_ "embed"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"slices"
	"strconv"
	"text/template"

	addChainAst "github.com/mmcloughlin/addchain/acc/ast"
)

//go:embed field_montgomery.go.tmpl
var fieldMontgomeryTemplateString string

//go:embed field_solinas.go.tmpl
var fieldSolinasTemplateString string

func GenerateFieldType(in *Input, fileName string, e, limbs, bitLen uint64, rootOfUnity, progenitorExp, modulus *big.Int) {
	type fieldModel struct {
		Pkg                string
		TypeName           string
		SqrtCall           string
		InvCall            string
		FiatPrefix         string
		Modulus            string
		E                  string
		Limbs              string
		BitLen             string
		ProgenitorExponent string
		RootOfUnity        string
		WideChunkWeight    string
		InvExponent        string
	}

	templateString := fieldMontgomeryTemplateString
	if in.Mode == SolinasMode {
		templateString = fieldSolinasTemplateString
	}
	tmpl := template.Must(template.New(in.GoType).
		Funcs(map[string]any{
			"exprType": func(expr addChainAst.Expr) string {
				return reflect.TypeOf(expr).Name()
			},
			"args": func(values ...any) (map[string]any, error) {
				if len(values)%2 != 0 {
					panic("args must be even")
				}
				dict := make(map[string]interface{}, len(values)/2)
				for i := 0; i < len(values); i += 2 {
					key, ok := values[i].(string)
					if !ok {
						panic("dict keys must be strings")
					}
					dict[key] = values[i+1]
				}
				return dict, nil
			},
		}).
		Parse(templateString),
	)

	outFile := Must(os.Create(fileName))
	defer outFile.Close()

	fieldBytes := (bitLen + 7) / 8
	// The weight 2^(8*(fieldBytes-1)) mod p of one chunk of SetBytesWide.
	wideChunkWeight := new(big.Int).Lsh(big.NewInt(1), uint(8*(fieldBytes-1)))
	wideChunkWeight.Mod(wideChunkWeight, modulus)

	Must0(tmpl.Execute(outFile, fieldModel{
		Pkg:                in.GoPackage,
		TypeName:           in.GoType,
		SqrtCall:           in.SqrtFunc,
		InvCall:            in.InvFunc,
		FiatPrefix:         FiatPrefix + in.GoType,
		Modulus:            biToArray(modulus),
		E:                  strconv.Itoa(int(e)),
		Limbs:              strconv.Itoa(int(limbs)),
		BitLen:             strconv.Itoa(int(bitLen)),
		ProgenitorExponent: biToArray(progenitorExp),
		RootOfUnity:        hexBE(rootOfUnity, fieldBytes),
		WideChunkWeight:    hexBE(wideChunkWeight, fieldBytes),
		InvExponent:        biToArray(new(big.Int).Sub(modulus, big.NewInt(2))),
	}))
}

// hexBE encodes bi as big-endian hex padded to size bytes, the input format of MustSetHex.
func hexBE(bi *big.Int, size uint64) string {
	buf := make([]byte, size)
	bi.FillBytes(buf)
	return hex.EncodeToString(buf)
}

func biToArray(bi *big.Int) string {
	biBytes := bi.Bytes()
	slices.Reverse(biBytes)

	result := ""
	for i, b := range biBytes {
		result += fmt.Sprintf("0x%02x", b)
		if i != len(biBytes)-1 {
			result += ", "
		}
	}
	return result
}
