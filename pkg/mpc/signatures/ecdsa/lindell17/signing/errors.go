package signing

import "github.com/bronlabs/errs-go/errs"

var (
	// ErrInvalidArgument indicates missing or inconsistent inputs.
	ErrInvalidArgument = errs.New("invalid argument")
	// ErrRound is returned when rounds are invoked out of order.
	ErrRound = errs.New("invalid round")
	// ErrMissing indicates required data is missing.
	ErrMissing = errs.New("missing")
	// ErrValidation indicates a validation error in message fields.
	ErrValidation = errs.New("validation error")
)
