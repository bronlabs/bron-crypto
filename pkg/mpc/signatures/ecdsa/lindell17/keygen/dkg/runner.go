package dkg

import (
	"context"
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/network/exchange"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

const (
	// ProtocolName identifies Lindell17 DKG round-completion notifications.
	ProtocolName = "ECDSA_LINDELL17_DKG"

	r1CorrelationID = "BRON_CRYPTO_LINDELL17_DKG_R1"
)

func _[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]]() {
	var _ network.Runner[*lindell17.Shard[P, B, S]] = (*runner[P, B, S])(nil)
}

type runner[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	participant *Participant[P, B, S]
}

// NewRunner constructs a network runner that drives the single broadcast
// round of the Lindell17 DKG over the complete MSP shareholder set. In
// production, paillierKeyLen must be at least DefaultPaillierKeyLen. prng must
// be cryptographically secure. All participants in one session must use the
// same paillierKeyLen.
func NewRunner[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	ctx *session.Context,
	baseShard *mpc.BaseShard[P, S],
	paillierKeyLen int,
	curve ecdsa.Curve[P, B, S],
	prng io.Reader,
) (network.Runner[*lindell17.Shard[P, B, S]], error) {
	participant, err := NewParticipant(ctx, baseShard, paillierKeyLen, curve, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create participant")
	}
	return &runner[P, B, S]{participant: participant}, nil
}

// Run broadcasts the local round-1 message, verifies the others and emits a
// completion notification after each local round succeeds.
func (r *runner[P, B, S]) Run(ctx context.Context, rt *network.Router, callback network.NotificationCallback) (*lindell17.Shard[P, B, S], error) {
	quorum := r.participant.ctx.Quorum()

	r1Out, err := r.participant.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot run round 1")
	}
	network.NotifyRoundCompleted(callback, ProtocolName, 1)
	r2In, err := exchange.BroadcastExchange(ctx, rt, r1CorrelationID, quorum, r1Out)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot exchange round 1 messages")
	}

	shard, err := r.participant.Round2(r2In)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot run round 2")
	}
	network.NotifyRoundCompleted(callback, ProtocolName, 2)
	return shard, nil
}
