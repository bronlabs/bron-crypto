// Package vecpedersencom provides prime-order vector Pedersen commitments:
// C = g_1^{m_1} · … · g_n^{m_n} · h^r over a prime-order group whose n+1
// generators have no known discrete-log relation. The scheme commits to a
// vector of n scalars with a single scalar witness and a single group
// element, is perfectly hiding and computationally binding under the
// discrete-log assumption, additively homomorphic, and supports
// re-randomisation. Keys from the sampling and extraction constructors use the
// group's canonical generator as g_1. A TrapdoorKey holding
// lambda_i = log_{g_1}(g_i) and mu = log_{g_1}(h) can equivocate, which is
// useful in simulation-based proofs but breaks binding for its holder. The
// n = 1 case coincides with pedersencom.
//
// See README.md for details.
package vecpedersencom
