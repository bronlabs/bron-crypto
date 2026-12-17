package rvole_softspoken

import "github.com/bronlabs/errs-go/errs"

var (
	// ErrFailed represents failed.
	ErrFailed = errs.New("failed")
	// ErrValidation represents validation failed.
	ErrValidation = errs.New("validation failed")
	// ErrNil represents nil.
	ErrNil = errs.New("nil")
)
