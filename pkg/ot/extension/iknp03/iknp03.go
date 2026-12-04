package iknp03

import "github.com/bronlabs/bron-crypto/pkg/ot"

const (
	// protocolDomainSeparator is appended to the session transcript when a
	// participant is created.
	protocolDomainSeparator = "BRON_CRYPTO-IKNP03-"
	// uLabel labels the receiver's columns u_1..u_κ, which both parties append
	// to the transcript at every extension.
	uLabel = "BRON_CRYPTO-IKNP03-U-"
	// extensionGranularity is the unit of the extension length l: a positive
	// multiple of one block of choice bits, which also keeps l a multiple of
	// the transposition's blockBits.
	extensionGranularity = ot.BlockBits
	// blockBits is the granularity of the bit-matrix transposition.
	blockBits = 64
	// MaxExtension keeps the size of one extension below the CBOR array limit
	// for OT outputs. For larger batches, make successive Extend calls on the
	// same participants.
	MaxExtension = 1 << 16
)
