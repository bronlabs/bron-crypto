package ot

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/serde"
)

// ReceiverOutput holds the receiver's packed choice bits and, for each OT of a
// batch, the message it chose: Messages()[i] is the sender's message selected
// by choice bit i. The same two parameters as in SenderOutput describe a batch:
// L, the number of OTs and of choice bits, a positive multiple of 8 enforced by
// NewReceiverOutput and UnmarshalCBOR, and K = BlockBits, the message length.
type ReceiverOutput struct {
	choices  Choices
	messages []Block
}

// receiverOutputDTO is the wire shape. Every block decodes through
// Block.UnmarshalCBOR, which rejects any width other than BlockBytes.
type receiverOutputDTO struct {
	Choices  Choices `cbor:"choices"`
	Messages []Block `cbor:"messages"`
}

// NewReceiverOutput wraps packed choice bits and the chosen messages, rejecting
// an empty batch, a batch length L that is not a multiple of 8 and choices that
// do not hold exactly L bits. The slices are retained, not copied.
func NewReceiverOutput(choices Choices, messages []Block) (*ReceiverOutput, error) {
	count := len(messages)
	if err := validateBatchLength(count); err != nil {
		return nil, err
	}
	if choices.BitLen() != count {
		return nil, ErrInvalidArgument.WithMessage("choices holds %d bits, expected %d for %d OTs", choices.BitLen(), count, count)
	}
	return &ReceiverOutput{choices: choices, messages: messages}, nil
}

// InferredL returns the number of OTs L in the batch, which equals the number
// of choice bits, or 0 for a zero-value ReceiverOutput.
func (r *ReceiverOutput) InferredL() int {
	if r == nil {
		return 0
	}
	return len(r.messages)
}

// Choices returns the L packed choice bits.
func (r *ReceiverOutput) Choices() Choices {
	if r == nil {
		return nil
	}
	return r.choices
}

// Messages returns the chosen messages, indexed by OT.
func (r *ReceiverOutput) Messages() []Block {
	if r == nil {
		return nil
	}
	return r.messages
}

// MarshalCBOR encodes the choice bits and the chosen messages.
func (r *ReceiverOutput) MarshalCBOR() ([]byte, error) {
	if r == nil {
		return nil, ErrInvalidArgument.WithMessage("receiver output must not be nil")
	}
	out, err := serde.MarshalCBOR(&receiverOutputDTO{Choices: r.choices, Messages: r.messages})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal receiver output")
	}
	return out, nil
}

// UnmarshalCBOR decodes choice bits and messages, every message checked for
// its width by Block.UnmarshalCBOR, and validates them through
// NewReceiverOutput, so that decoded data satisfies the same invariants as
// constructed data. This is a deserialisation trust boundary.
func (r *ReceiverOutput) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[receiverOutputDTO](data)
	if err != nil {
		return errs.Join(ErrSerialisation, errs.Wrap(err)).WithMessage("failed to unmarshal receiver output")
	}
	out, err := NewReceiverOutput(dto.Choices, dto.Messages)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid receiver output in unmarshalled data")
	}
	*r = *out
	return nil
}
