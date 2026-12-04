package ot

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/serde"
)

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

// InferredL returns the number of OTs L in the batch, which equals the number
// of receiver choice bits, or 0 for a zero-value SenderOutput.
func (s *SenderOutput) InferredL() int {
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

// MarshalCBOR encodes the message pairs.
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

// SenderCorrelatedOutput holds the sender's side of a batch of correlated OTs:
// the two messages of the i-th OT are Messages()[i] and Messages()[i] XOR
// Delta(), where Delta() is the single correlation shared by the whole batch. The
// correlation is secret: whoever learns it recovers the second message of every
// OT from the first, so in TinyOT-style use it is the sender's global MAC key.
// The same two parameters as in SenderOutput describe a batch: L, a positive
// multiple of 8 enforced by NewSenderCorrelatedOutput and UnmarshalCBOR, and
// K = BlockBits, the length of every message and of the correlation.
type SenderCorrelatedOutput struct {
	messages []Block
	delta    Block
}

// senderCorrelatedOutputDTO is the wire shape. Every block decodes through
// Block.UnmarshalCBOR, which rejects any width other than BlockBytes.
type senderCorrelatedOutputDTO struct {
	Messages []Block `cbor:"messages"`
	Delta    Block   `cbor:"delta"`
}

// NewSenderCorrelatedOutput wraps a batch of first messages and the correlation,
// rejecting an empty batch and a batch length L that is not a multiple of 8.
// The slice is retained, not copied.
func NewSenderCorrelatedOutput(messages []Block, delta Block) (*SenderCorrelatedOutput, error) {
	if err := validateBatchLength(len(messages)); err != nil {
		return nil, err
	}
	return &SenderCorrelatedOutput{messages: messages, delta: delta}, nil
}

// InferredL returns the number of OTs L in the batch, which equals the number
// of receiver choice bits, or 0 for a zero-value SenderCorrelatedOutput.
func (s *SenderCorrelatedOutput) InferredL() int {
	if s == nil {
		return 0
	}
	return len(s.messages)
}

// Messages returns the first message of each OT, indexed by OT; the second
// message of OT i is Messages()[i] XOR Delta().
func (s *SenderCorrelatedOutput) Messages() []Block {
	if s == nil {
		return nil
	}
	return s.messages
}

// Delta returns the secret correlation shared by every OT of the batch, or the
// zero block for a nil SenderCorrelatedOutput.
func (s *SenderCorrelatedOutput) Delta() Block {
	if s == nil {
		return Block{}
	}
	return s.delta
}

// MarshalCBOR encodes the first messages and the correlation. The encoding
// contains the secret correlation and must be protected accordingly.
func (s *SenderCorrelatedOutput) MarshalCBOR() ([]byte, error) {
	if s == nil {
		return nil, ErrInvalidArgument.WithMessage("sender correlated output must not be nil")
	}
	out, err := serde.MarshalCBOR(&senderCorrelatedOutputDTO{Messages: s.messages, Delta: s.delta})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal sender correlated output")
	}
	return out, nil
}

// UnmarshalCBOR decodes the first messages and the correlation, every block
// checked for its width by Block.UnmarshalCBOR, and validates them through
// NewSenderCorrelatedOutput, so that decoded data satisfies the same
// invariants as constructed data. This is a deserialisation trust boundary.
func (s *SenderCorrelatedOutput) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[senderCorrelatedOutputDTO](data)
	if err != nil {
		return errs.Join(ErrSerialisation, errs.Wrap(err)).WithMessage("failed to unmarshal sender correlated output")
	}
	out, err := NewSenderCorrelatedOutput(dto.Messages, dto.Delta)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid sender correlated output in unmarshalled data")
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
