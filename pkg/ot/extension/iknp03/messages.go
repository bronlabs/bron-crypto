package iknp03

import (
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// RoundExtendP2P carries the receiver's κ masked columns u_i = t_i⁰ ⊕ t_i¹ ⊕ x,
// each l bits packed least-significant bit first.
type RoundExtendP2P struct {
	U [][]byte `cbor:"u"`
}

// Validate checks that senderID, the identity the session runner authenticated,
// is the sender's counterparty, and that the message holds exactly κ columns of one common, positive length that is a multiple of
// 128 bits and at most MaxExtension.
func (m *RoundExtendP2P) Validate(sender *Sender, senderID sharing.ID) error {
	if m == nil || sender == nil {
		return ot.ErrValidation.WithMessage("message and sender must not be nil")
	}
	if senderID != sender.copartyID {
		return ot.ErrValidation.WithMessage("message from party %d, expected %d", senderID, sender.copartyID)
	}
	if kappa := ot.BlockBits; len(m.U) != kappa {
		return ot.ErrValidation.WithMessage("message holds %d columns, expected %d", len(m.U), kappa)
	}
	l := len(m.U[0]) * 8
	if l == 0 || l%extensionGranularity != 0 {
		return ot.ErrValidation.WithMessage("columns hold %d bits, expected a positive multiple of %d", l, extensionGranularity)
	}
	if l > MaxExtension {
		return ot.ErrValidation.WithMessage("message extends %d OTs, at most %d allowed", l, MaxExtension)
	}
	for i, column := range m.U {
		if len(column)*8 != l {
			return ot.ErrValidation.WithMessage("column %d holds %d bits, expected %d", i, len(column)*8, l)
		}
	}
	return nil
}
