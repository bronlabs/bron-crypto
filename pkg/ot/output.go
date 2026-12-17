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

// L returns the number of OTs L in the batch, which equals the number
// of choice bits, or 0 for a zero-value ReceiverOutput.
func (r *ReceiverOutput) L() int {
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

// MarshalCBOR encodes the choice bits and the chosen messages. The encoding
// contains the receiver's secrets, its choice bits and the messages it
// received, and must be protected accordingly.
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

// SenderOutput holds the sender's pair of messages for each OT of a batch.
// Messages()[i][c] is the c-th message of the i-th OT. Two parameters describe
// a batch, both in bits:
//   - L, the number of OTs, equal to the number of the receiver's choice bits,
//     a positive multiple of 8 enforced by NewSenderOutput and UnmarshalCBOR;
//   - K = BlockBits, the length of every message.
type SenderOutput struct {
	messages [][2]Block
}

// senderOutputDTO is the wire shape. Every pair is carried as a slice so that
// its length is checked on decoding: into a fixed-size array the decoder
// would zero-fill a short pair and drop the extra elements of a long one.
// Every block decodes through Block.UnmarshalCBOR, which rejects any width
// other than BlockBytes.
type senderOutputDTO struct {
	Messages [][]Block `cbor:"messages"`
}

// NewSenderOutput wraps a batch of message pairs, rejecting an empty batch and
// a batch length L that is not a multiple of 8. The slice is retained, not
// copied.
func NewSenderOutput(messages [][2]Block) (*SenderOutput, error) {
	if err := validateBatchLength(len(messages)); err != nil {
		return nil, err
	}
	return &SenderOutput{messages: messages}, nil
}

// L returns the number of OTs L in the batch, which equals the number
// of receiver choice bits, or 0 for a zero-value SenderOutput.
func (s *SenderOutput) L() int {
	if s == nil {
		return 0
	}
	return len(s.messages)
}

// Messages returns the message pairs, indexed by OT and then by message.
func (s *SenderOutput) Messages() [][2]Block {
	if s == nil {
		return nil
	}
	return s.messages
}

// MarshalCBOR encodes the message pairs. The encoding contains the sender's
// secrets, both messages of every OT, which seed the extension's PRGs, and
// must be protected accordingly.
func (s *SenderOutput) MarshalCBOR() ([]byte, error) {
	if s == nil {
		return nil, ErrInvalidArgument.WithMessage("sender output must not be nil")
	}
	dto := &senderOutputDTO{Messages: make([][]Block, len(s.messages))}
	for i := range s.messages {
		dto.Messages[i] = s.messages[i][:]
	}
	out, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal sender output")
	}
	return out, nil
}

// UnmarshalCBOR decodes a batch of message pairs, every pair checked to hold
// exactly two messages and every message for its width by
// Block.UnmarshalCBOR, and validates the batch through NewSenderOutput, so
// that decoded data satisfies the same invariants as constructed data. This
// is a deserialisation trust boundary.
func (s *SenderOutput) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[senderOutputDTO](data)
	if err != nil {
		return errs.Join(ErrSerialisation, errs.Wrap(err)).WithMessage("failed to unmarshal sender output")
	}
	messages := make([][2]Block, len(dto.Messages))
	for i, pair := range dto.Messages {
		if len(pair) != 2 {
			return ErrInvalidArgument.WithMessage("OT %d holds %d messages, expected 2, in unmarshalled data", i, len(pair))
		}
		messages[i] = [2]Block{pair[0], pair[1]}
	}
	out, err := NewSenderOutput(messages)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid sender output in unmarshalled data")
	}
	*s = *out
	return nil
}

// validateBatchLength checks that L is a positive multiple of 8.
func validateBatchLength(count int) error {
	if count == 0 {
		return ErrInvalidArgument.WithMessage("message batch must not be empty")
	}
	if count%8 != 0 {
		return ErrInvalidArgument.WithMessage("message batch length %d is not a multiple of 8", count)
	}
	return nil
}
