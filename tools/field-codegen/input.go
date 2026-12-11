package main

import (
	"flag"
	"os"
)

// Input is the command line and go:generate environment of one run.
type Input struct {
	Mode      Mode
	GoPackage string
	GoType    string
	Modulus   string
	SqrtFunc  string
	InvFunc   string
}

func ReadInput() Input {
	flags := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	modeFlag := flags.String("mode", "", "word-by-word-montgomery or unsaturated-solinas")
	modulusFlag := flags.String("modulus", "", "the order of the field (must be prime)")
	sqrtFuncFlag := flags.String("sqrt", "", "square root function")
	invFuncFlag := flags.String("inv", "", "inversion function (unsaturated-solinas only; default: Fermat exponentiation)")
	goTypeFlag := flags.String("type", "", "the name of type to be generated")
	Must0(flags.Parse(os.Args[1:]))

	mode := Mode(*modeFlag)
	if mode != MontgomeryMode && mode != SolinasMode {
		panic("invalid mode")
	}

	goPackage := os.Getenv("GOPACKAGE")
	if goPackage == "" {
		panic("GOPACKAGE environment variable not set")
	}
	if os.Getenv("GOFILE") == "" {
		panic("GOFILE environment variable not set")
	}

	if mode != SolinasMode && *invFuncFlag != "" {
		panic("--inv is only supported for unsaturated-solinas")
	}

	return Input{
		Mode:      mode,
		GoPackage: goPackage,
		GoType:    *goTypeFlag,
		Modulus:   *modulusFlag,
		SqrtFunc:  *sqrtFuncFlag,
		InvFunc:   *invFuncFlag,
	}
}
