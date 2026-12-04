// Package rvole holds what the instantiations of the DKLs23 random vector OLE
// (Protocol 5.2 of eprint 2023/765) share: the number of random OTs ξ, the
// expansion of one OT output into a whole row of field elements and the
// derivation of the gadget vector g. The protocol itself lives in the
// subpackages softspoken and bbot, which differ only in where the ξ random
// OTs come from.
//
// See README.md for the parameters, the issues they address and the references.
package rvole
