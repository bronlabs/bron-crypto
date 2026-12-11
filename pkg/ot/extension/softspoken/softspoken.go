package softspoken

import (
	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

const (
	// Kappa is the computational security parameter κ of KOS15 Figure 10: the
	// number of base OTs, the width of the rows and of Δ and the length of the
	// output messages, all one ot.Block.
	Kappa = ot.BlockBits
	// Sigma is the security parameter s of KOS15 Figure 10: the consistency
	// check works over F_{2^Sigma} and every extension costs Sigma extra OTs
	// that only serve the check. The figure takes s statistical, but the
	// challenge is derived by Fiat–Shamir here, so a malicious receiver can
	// brute-force a convenient challenge and DKLs23 Section 5.1 require every
	// occurrence of s to be replaced by the computational parameter: hence
	// base.ComputationalSecurityBits rather than base.StatisticalSecurityBits.
	// It is also the block size of the check, so the extension length ℓ must
	// be a multiple of it.
	Sigma = base.ComputationalSecurityBits
	// MaxExtension is the largest ℓ one Extend may produce; it keeps the size
	// of one extension below the CBOR array limit for OT outputs. For larger
	// batches, make successive Extend calls on the same participants.
	MaxExtension = 1 << 16

	sigmaBytes = Sigma / 8

	// protocolDomainSeparator is appended to the session transcript when a
	// participant is created.
	protocolDomainSeparator = "BRON_CRYPTO-SOFTSPOKEN-"
	// uLabel labels the receiver's columns u_1..u_κ, which both parties append
	// to the transcript at every extension before the challenge is derived.
	uLabel = "BRON_CRYPTO-SOFTSPOKEN-U-"
	// chiLabel labels the extraction of the Fiat–Shamir challenge χ.
	chiLabel = "BRON_CRYPTO-SOFTSPOKEN-CHALLENGE"
	// responseLabel labels the receiver's check responses x̄, t̄¹..t̄^κ, which
	// both parties append to the transcript.
	responseLabel = "BRON_CRYPTO-SOFTSPOKEN-RESPONSE-"
	// hashInstanceLabel labels the extraction of the hash instance of one
	// extension from the transcript.
	hashInstanceLabel = "BRON_CRYPTO-SOFTSPOKEN-HASH-INSTANCE"
)

// The check works in the field of bf128, so Sigma is tied to its size; this
// fails to compile if either moves.
var _ = ([1]struct{}{})[Sigma-bf128.FieldElementSize*8]
