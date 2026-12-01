package paillierrange

import (
	"github.com/bronlabs/bron-crypto/pkg/proofs"
)

var (
	// ErrInvalidArgument indicates missing or inconsistent protocol inputs.
	ErrInvalidArgument = proofs.ErrInvalidArgument
	// ErrValidationFailed indicates that a statement/witness pair or a received
	// message is malformed or inconsistent.
	ErrValidationFailed = proofs.ErrValidationFailed
	// ErrVerificationFailed indicates a failed argument verification.
	ErrVerificationFailed = proofs.ErrVerificationFailed
	// ErrRound is returned when rounds are invoked out of order.
	ErrRound = proofs.ErrRound
	// ErrFailed signals an unrecoverable internal error.
	ErrFailed = proofs.ErrFailed
)
