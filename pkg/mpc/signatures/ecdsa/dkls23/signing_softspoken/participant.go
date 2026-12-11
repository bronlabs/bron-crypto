package signing_softspoken

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/hashcom"
	rvole_softspoken "github.com/bronlabs/bron-crypto/pkg/mpc/rvole/softspoken"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/scheme/kw"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/vss/feldman"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/dkls23"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	"github.com/bronlabs/bron-crypto/pkg/ot/base/mrr21"
	"github.com/bronlabs/bron-crypto/pkg/ot/extension/softspoken"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

const (
	transcriptLabel = "BRON_CRYPTO_TECDSA_DKLS23_ECBBOT_SOFTSPOKEN-"
	mulLabel        = "BRON_CRYPTO_TECDSA_DKLS23_ECBBOT_SOFTSPOKEN_MUL-"
	ckLabel         = "BRON_CRYPTO_TECDSA_DKLS23_ECBBOT_SOFTSPOKEN_CK-"
	ecbbotLabel     = "BRON_CRYPTO_TECDSA_DKLS23_ECBBOT_SOFTSPOKEN_BASE_OT-"
)

// Cosigner represents a signing participant.
type Cosigner[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	ctx           *session.Context
	shard         *dkls23.Shard[P, B, S]
	suite         *ecdsa.Suite[P, B, S]
	sharingScheme *feldman.Scheme[P, S]
	prng          io.Reader

	baseOtSenders   map[sharing.ID]*mrr21.Sender[P, S]
	baseOtReceivers map[sharing.ID]*mrr21.Receiver[P, S]
	aliceMul        map[sharing.ID]*rvole_softspoken.Alice[P, B, S]
	bobMul          map[sharing.ID]*rvole_softspoken.Bob[P, B, S]

	state State[P, B, S]
}

// State tracks per-round signing state.
type State[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	baseOtReceiverOutputs map[sharing.ID]*ot.ReceiverOutput
	baseOtSenderOutputs   map[sharing.ID]*ot.SenderOutput

	round          network.Round
	ck             *hashcom.CommitmentKey
	r              S
	bigR           map[sharing.ID]P
	bigRCommitment map[sharing.ID]hashcom.Commitment
	bigRWitness    hashcom.Witness
	phi            S
	chi            map[sharing.ID]S
	c              map[sharing.ID][]S
	sk             S
	pk             map[sharing.ID]P
	nonce          P
}

// NewCosigner returns a new cosigner.
func NewCosigner[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, suite *ecdsa.Suite[P, B, S], shard *dkls23.Shard[P, B, S], prng io.Reader) (*Cosigner[P, B, S], error) {
	if ctx == nil || suite == nil || shard == nil || prng == nil {
		return nil, dkls23.ErrNil.WithMessage("argument")
	}
	if suite.IsDeterministic() {
		return nil, dkls23.ErrValidationFailed.WithMessage("suite must be non-deterministic")
	}
	if ctx.HolderID() != shard.Share().ID() {
		return nil, dkls23.ErrValidationFailed.WithMessage("inconsistent share id")
	}
	if !ctx.Quorum().Contains(shard.Share().ID()) {
		return nil, dkls23.ErrValidationFailed.WithMessage("sharing id not part of the quorum")
	}
	if !shard.MSP().Accepts(ctx.Quorum().List()...) {
		return nil, dkls23.ErrValidationFailed.WithMessage("unqualified quorum")
	}

	kwScheme, err := kw.NewInducedScheme(shard.MSP())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create signing scheme")
	}
	curve := algebra.StructureMustBeAs[ecdsa.Curve[P, B, S]](shard.PublicKeyValue().Structure())
	vssScheme, err := feldman.NewSchemeFromKW(curve, kwScheme)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create feldman scheme")
	}
	sid := ctx.SessionID()
	ctx.Transcript().AppendDomainSeparator(fmt.Sprintf("%s%s", transcriptLabel, hex.EncodeToString(sid[:])))

	// κ base OTs per pair seed the extension, with the roles reversed: this
	// party is the base-OT sender where it is Bob of the rVOLE and the base-OT
	// receiver where it is Alice.
	otSenders := make(map[sharing.ID]*mrr21.Sender[P, S])
	otReceivers := make(map[sharing.ID]*mrr21.Receiver[P, S])
	sharingID := shard.Share().ID()
	for id := range ctx.OtherPartiesOrdered() {
		otCtx, err := ctx.SubContext(hashset.NewComparable(ctx.HolderID(), id).Freeze())
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("error creating subcontext")
		}
		otCtx.Transcript().AppendBytes(ecbbotLabel, binary.LittleEndian.AppendUint64(nil, uint64(sharingID)), binary.LittleEndian.AppendUint64(nil, uint64(id)))
		otSender, err := mrr21.NewSender[P, S](otCtx, suite.Curve(), softspoken.Kappa, prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("error creating base OT sender")
		}

		otCtx, err = ctx.SubContext(hashset.NewComparable(ctx.HolderID(), id).Freeze())
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("error creating subcontext")
		}
		otCtx.Transcript().AppendBytes(ecbbotLabel, binary.LittleEndian.AppendUint64(nil, uint64(id)), binary.LittleEndian.AppendUint64(nil, uint64(sharingID)))
		otReceiver, err := mrr21.NewReceiver[P, S](otCtx, suite.Curve(), softspoken.Kappa, prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("error creating bbot receiver")
		}

		otSenders[id] = otSender
		otReceivers[id] = otReceiver
	}

	//nolint:exhaustruct // lazy initialisation
	c := &Cosigner[P, B, S]{
		ctx:             ctx,
		shard:           shard,
		suite:           suite,
		sharingScheme:   vssScheme,
		prng:            prng,
		baseOtSenders:   otSenders,
		baseOtReceivers: otReceivers,
		aliceMul:        make(map[sharing.ID]*rvole_softspoken.Alice[P, B, S]),
		bobMul:          make(map[sharing.ID]*rvole_softspoken.Bob[P, B, S]),
		//nolint:exhaustruct // lazy initialisation
		state: State[P, B, S]{
			baseOtReceiverOutputs: make(map[sharing.ID]*ot.ReceiverOutput),
			baseOtSenderOutputs:   make(map[sharing.ID]*ot.SenderOutput),
			round:                 1,
		},
	}
	return c, nil
}

// SharingID returns the participant sharing identifier.
func (c *Cosigner[P, B, S]) SharingID() sharing.ID {
	return c.ctx.HolderID()
}

// Quorum returns the protocol quorum.
func (c *Cosigner[P, B, S]) Quorum() network.Quorum {
	return c.ctx.Quorum()
}

// Suite returns the ECDSA suite the cosigner signs with.
func (c *Cosigner[P, B, S]) Suite() *ecdsa.Suite[P, B, S] {
	return c.suite
}

// PublicKey returns the public key of the cosigner's shard.
func (c *Cosigner[P, B, S]) PublicKey() *ecdsa.PublicKey[P, B, S] {
	return c.shard.PublicKey()
}

// Nonce returns the aggregated nonce point R computed in the last round; it
// fails until the cosigner has produced its partial signature.
func (c *Cosigner[P, B, S]) Nonce() (P, error) {
	if utils.IsNil(c.state.nonce) {
		var nilP P
		return nilP, dkls23.ErrValidationFailed.WithMessage("the cosigner has not produced its partial signature")
	}
	return c.state.nonce, nil
}
