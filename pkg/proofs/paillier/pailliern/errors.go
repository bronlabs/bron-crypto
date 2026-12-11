package pailliern

import (
	"github.com/bronlabs/bron-crypto/pkg/proofs"
)

var (
	// ErrInvalidArgument indicates missing or inconsistent protocol inputs.
	ErrInvalidArgument = proofs.ErrInvalidArgument
	// ErrValidationFailed indicates that a key, a challenge or a received
	// message is malformed or inconsistent.
	ErrValidationFailed = proofs.ErrValidationFailed
	// ErrVerificationFailed indicates a failed proof verification.
	ErrVerificationFailed = proofs.ErrVerificationFailed
	// ErrRound is returned when rounds are invoked out of order.
	ErrRound = proofs.ErrRound
)
