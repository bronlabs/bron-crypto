package softspoken

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// RoundExtendP2P is the receiver's only message of an extension: the κ masked
// columns u_i = t_i⁰ ⊕ t_i¹ ⊕ x of the correlated extension, each ℓ' bits
// packed least-significant bit first, and the consistency-check responses x̄
// and t̄¹..t̄^κ.
type RoundExtendP2P struct {
	U         [][]byte
	XResponse *bf128.FieldElement
	TResponse []*bf128.FieldElement
}

type roundExtendP2PDTO struct {
	U         [][]byte `cbor:"u"`
	XResponse []byte   `cbor:"x"`
	TResponse [][]byte `cbor:"t"`
}

// Validate checks that senderID, the identity the session runner
// authenticated, is the sender's counterparty, that the message holds exactly
// κ columns of one common length ℓ' that is a multiple of Sigma, at least 2·Sigma
// and at most MaxExtension + Sigma, and that it carries x̄ and exactly κ
// responses t̄ⁱ.
func (m *RoundExtendP2P) Validate(sender *Sender, senderID sharing.ID) error {
	if m == nil || sender == nil {
		return ot.ErrValidation.WithMessage("message and sender must not be nil")
	}
	if senderID != sender.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, sender.copartyID)
	}
	if len(m.U) != Kappa {
		return ot.ErrValidation.WithMessage("message holds %d columns, expected %d", len(m.U), Kappa)
	}
	lPrime := len(m.U[0]) * 8
	if lPrime%Sigma != 0 || lPrime < 2*Sigma {
		return ot.ErrValidation.WithMessage("message extends %d OTs, expected a multiple of %d of at least %d", lPrime, Sigma, 2*Sigma)
	}
	if lPrime > MaxExtension+Sigma {
		return ot.ErrValidation.WithMessage("message extends %d OTs, at most %d allowed", lPrime, MaxExtension+Sigma)
	}
	for i, column := range m.U {
		if len(column)*8 != lPrime {
			return ot.ErrValidation.WithMessage("column %d holds %d bits, expected %d", i, len(column)*8, lPrime)
		}
	}
	if m.XResponse == nil {
		return ot.ErrValidation.WithMessage("x response must not be nil")
	}
	if len(m.TResponse) != Kappa {
		return ot.ErrValidation.WithMessage("message holds %d t responses, expected %d", len(m.TResponse), Kappa)
	}
	for i, t := range m.TResponse {
		if t == nil {
			return ot.ErrValidation.WithMessage("t response %d must not be nil", i)
		}
	}
	return nil
}

// MarshalCBOR encodes the columns and the responses as field-element bytes.
func (m *RoundExtendP2P) MarshalCBOR() ([]byte, error) {
	if m == nil || m.XResponse == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("message and x response must not be nil")
	}
	t := make([][]byte, len(m.TResponse))
	for i := range m.TResponse {
		if m.TResponse[i] == nil {
			return nil, ot.ErrInvalidArgument.WithMessage("t response %d must not be nil", i)
		}
		t[i] = m.TResponse[i].Bytes()
	}
	out, err := serde.MarshalCBOR(&roundExtendP2PDTO{U: m.U, XResponse: m.XResponse.Bytes(), TResponse: t})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal extend message")
	}
	return out, nil
}

// UnmarshalCBOR decodes the message, parsing the responses as elements of
// F_{2^Sigma} of exactly Sigma bits. This is a deserialisation trust boundary;
// the structural checks that need the sender's parameters are done by Validate.
func (m *RoundExtendP2P) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[roundExtendP2PDTO](data)
	if err != nil {
		return errs.Join(ot.ErrSerialisation, errs.Wrap(err)).WithMessage("failed to unmarshal extend message")
	}
	field := bf128.NewField()
	x, err := field.FromBytes(dto.XResponse)
	if err != nil {
		return errs.Join(ot.ErrInvalidArgument, errs.Wrap(err)).WithMessage("invalid x response in unmarshalled data")
	}
	t := make([]*bf128.FieldElement, len(dto.TResponse))
	for i, raw := range dto.TResponse {
		t[i], err = field.FromBytes(raw)
		if err != nil {
			return errs.Join(ot.ErrInvalidArgument, errs.Wrap(err)).WithMessage("invalid t response %d in unmarshalled data", i)
		}
	}
	*m = RoundExtendP2P{U: dto.U, XResponse: x, TResponse: t}
	return nil
}
