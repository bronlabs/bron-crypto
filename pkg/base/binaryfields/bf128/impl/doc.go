// Package impl is the low-level arithmetic of GF(2^128) behind bf128: the
// in-place Element of the algebra/impl contract, with little-endian byte
// encodings, the carry-less multiply kernels for amd64, arm64 and riscv64
// with a portable fallback, and the dot product that the OT extensions use
// for their universal hash.
package impl
