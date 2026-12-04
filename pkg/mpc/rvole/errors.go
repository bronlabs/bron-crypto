package rvole

import "github.com/bronlabs/errs-go/errs"

// ErrInvalidArgument is returned when a helper receives a malformed argument.
var ErrInvalidArgument = errs.New("invalid argument")
