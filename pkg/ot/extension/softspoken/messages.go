package softspoken

import (
	"github.com/bronlabs/errs-go/errs"

	bf128Impl "github.com/bronlabs/bron-crypto/pkg/base/binaryfields/bf128/impl"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/extension/iknp03"
)

// RoundExtendP2P is the receiver's only message of an extension: the F_COTe
// columns and the consistency-check responses x̄ and t̄¹..t̄^κ.
type RoundExtendP2P struct {
	COTEMessage *iknp03.RoundExtendP2P
	XResponse   bf128Impl.Element
	TResponse   []bf128Impl.Element
}

type roundExtendP2PDTO struct {
	COTEMessage *iknp03.RoundExtendP2P `cbor:"cote"`
	XResponse   []byte                 `cbor:"x"`
	TResponse   [][]byte               `cbor:"t"`
}

// Validate checks that senderID, the identity the session runner authenticated,
// is the sender's counterparty, that
// its F_COTe part is valid for ℓ' = ℓ + sigma with ℓ a positive multiple of
// sigma, and that it carries exactly κ responses t̄ⁱ.
func (m *RoundExtendP2P) Validate(sender *Sender, senderID sharing.ID) error {
	if m == nil || sender == nil {
		return ot.ErrValidation.WithMessage("message and sender must not be nil")
	}
	if senderID != sender.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, sender.copartyID)
	}
	if m.COTEMessage == nil {
		return ot.ErrValidation.WithMessage("COTe message must not be nil")
	}
	if err := m.COTEMessage.Validate(sender.cote, senderID); err != nil {
		return errs.Wrap(err).WithMessage("invalid COTe message")
	}
	lPrime := len(m.COTEMessage.U[0]) * 8
	if lPrime%sigma != 0 || lPrime < 2*sigma {
		return ot.ErrValidation.WithMessage("message extends %d OTs, expected a multiple of %d of at least %d", lPrime, sigma, 2*sigma)
	}
	if kappa := ot.BlockBits; len(m.TResponse) != kappa {
		return ot.ErrValidation.WithMessage("message holds %d t responses, expected %d", len(m.TResponse), kappa)
	}
	return nil
}

// MarshalCBOR encodes the F_COTe message and the responses as little-endian
// field-element bytes.
func (m *RoundExtendP2P) MarshalCBOR() ([]byte, error) {
	if m == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("message must not be nil")
	}
	t := make([][]byte, len(m.TResponse))
	for i := range m.TResponse {
		t[i] = m.TResponse[i].Bytes()
	}
	out, err := serde.MarshalCBOR(&roundExtendP2PDTO{COTEMessage: m.COTEMessage, XResponse: m.XResponse.Bytes(), TResponse: t})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal extend message")
	}
	return out, nil
}

// UnmarshalCBOR decodes the message, parsing the responses as elements of
// F_{2^sigma}. This is a deserialisation trust boundary; the structural checks
// that need the sender's parameters are done by Validate.
func (m *RoundExtendP2P) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[roundExtendP2PDTO](data)
	if err != nil {
		return errs.Join(ot.ErrSerialisation, errs.Wrap(err)).WithMessage("failed to unmarshal extend message")
	}
	var x bf128Impl.Element
	if x.SetBytes(dto.XResponse) != ct.True {
		return ot.ErrInvalidArgument.WithMessage("x response holds %d bytes, expected %d, in unmarshalled data", len(dto.XResponse), sigmaBytes)
	}
	t := make([]bf128Impl.Element, len(dto.TResponse))
	for i, raw := range dto.TResponse {
		if t[i].SetBytes(raw) != ct.True {
			return ot.ErrInvalidArgument.WithMessage("t response %d holds %d bytes, expected %d, in unmarshalled data", i, len(raw), sigmaBytes)
		}
	}
	*m = RoundExtendP2P{COTEMessage: dto.COTEMessage, XResponse: x, TResponse: t}
	return nil
}
