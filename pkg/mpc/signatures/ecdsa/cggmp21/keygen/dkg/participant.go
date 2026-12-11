package dkg

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/commitments/hashcom"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/cggmp21"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/proofs/cggmp21/blummod"
	"github.com/bronlabs/bron-crypto/pkg/proofs/prm"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

const (
	domainSeparator = "BRON_CRYPTO_DKG_CGGMP21-"
	ckLabel         = "BRON_CRYPTO_DKG_CGGMP21_CK-"
	proverIDLabel   = "BRON_CRYPTO_DKG_CGGMP21_PROVER_ID-"
	ridLabel        = "BRON_CRYPTO_DKG_CGGMP21_RID-"
)

// Participant runs one party's side of CGGMP21 auxiliary-information generation
// (Figure 7, with the key-refresh part omitted). Over four rounds it samples
// this party's Paillier and ring-Pedersen keys, proves them well-formed,
// verifies every other party's keys and proofs, and attaches the agreed
// auxiliary information to the supplied base shard. It is single-use, holds
// secret key material in its state, and its round methods are not safe for
// concurrent use.
type Participant[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	ctx          *session.Context
	curve        ecdsa.Curve[P, B, S]
	baseShard    *mpc.BaseShard[P, S]
	params       *cggmp21.Parameters[P, B, S]
	prng         io.Reader
	round        network.Round
	subsetQuorum bool
	state        state[P, B, S]
}

type state[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	paillierSecretKey     *paillier.SecretKey
	ringPedersenSecretKey *intcom.TrapdoorKey

	commitmentKey *hashcom.CommitmentKey

	prmfs              *fiatshamir.Protocol[*prm.Statement, *prm.Witness, *prm.Commitment, *prm.State, *prm.Response]
	prmVerifierCtx     map[sharing.ID]*session.Context
	blummodfs          *fiatshamir.Protocol[*blummod.Statement, *blummod.Witness, *blummod.Commitment, *blummod.State, *blummod.Response]
	blummodVerifierCtx map[sharing.ID]*session.Context

	facVerifierCtx map[sharing.ID]*session.Context

	psiI   compiler.NIZKPoKProof
	rid    []byte
	comMsg *CommitmentMessage[P, B, S]
	uI     hashcom.Witness

	receivedVjs map[sharing.ID]hashcom.Commitment

	receivedPaillierPublicKeys         map[sharing.ID]*paillier.PublicKey
	receivedRingPedersenCommitmentKeys map[sharing.ID]*intcom.CommitmentKey
}

// NewParticipant binds a participant to a session context, the party's existing
// secret-share base shard, and an explicit randomness source. It checks that the
// context's holder identity and quorum match the base shard, derives the
// hash-commitment key from the session transcript (domain-separated per this
// protocol), and instantiates the Fiat-Shamir compilers for the Π_prm and Π_mod
// proofs. The base shard's public key must live over an ECDSA curve. prng must
// be a cryptographically secure source AND safe for concurrent use (e.g.
// crypto/rand.Reader, or a wrapper such as prng.NewThreadSafeReader): Round1
// samples the Paillier and ring-Pedersen keys from it in concurrent
// goroutines.
func NewParticipant[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, baseShard *mpc.BaseShard[P, S], prng io.Reader) (*Participant[P, B, S], error) {
	return newParticipant(ctx, baseShard, prng, false)
}

// NewSubsetParticipant is NewParticipant for a session whose quorum is a
// qualified subset of the base shard's shareholders rather than the full set.
// The auxiliary information is generated for — and the resulting shard is only
// usable by — exactly that subset; Round4 assembles it via NewSubsetShard, so
// the shard does not survive a serialisation round-trip. Intended for
// ephemeral in-session generation immediately before signing. Everything else
// matches NewParticipant.
func NewSubsetParticipant[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, baseShard *mpc.BaseShard[P, S], prng io.Reader) (*Participant[P, B, S], error) {
	return newParticipant(ctx, baseShard, prng, true)
}

func newParticipant[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](ctx *session.Context, baseShard *mpc.BaseShard[P, S], prng io.Reader, subsetQuorum bool) (*Participant[P, B, S], error) {
	if ctx == nil || baseShard == nil || prng == nil {
		return nil, cggmp21.ErrNil.WithMessage("ctx/baseShard/prng is nil")
	}
	if ctx.HolderID() != baseShard.Share().ID() {
		return nil, cggmp21.ErrValidationFailed.WithMessage("sharing id not part of the quorum")
	}
	if subsetQuorum {
		shareholders := baseShard.MSP().Shareholders()
		for id := range ctx.Quorum().Iter() {
			if !shareholders.Contains(id) {
				return nil, cggmp21.ErrValidationFailed.WithMessage("quorum member %d is not a shareholder", id)
			}
		}
		if !baseShard.MSP().Accepts(ctx.Quorum().List()...) {
			return nil, cggmp21.ErrValidationFailed.WithMessage("quorum is not a qualified subset of the base shard's shareholders")
		}
	} else if !baseShard.MSP().Shareholders().Equal(ctx.Quorum()) {
		return nil, cggmp21.ErrValidationFailed.WithMessage("quorum does not match base shard's shareholders")
	}
	ctx.Transcript().AppendDomainSeparator(domainSeparator)

	curve, err := algebra.StructureAs[ecdsa.Curve[P, B, S]](baseShard.PublicKeyValue().Structure())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("base shard public key value does not have the expected structure")
	}

	prmInteractiveProtocol, err := prm.NewProtocol(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create PRM protocol")
	}
	prmfs, err := fiatshamir.NewCompiler(prmInteractiveProtocol)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create Fiat-Shamir compiler")
	}

	commitmentKey, err := hashcom.ExtractCommitmentKey(ctx.Transcript(), ckLabel)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not extract commitment key from transcript")
	}

	blummodInteractiveProtocol, err := blummod.NewProtocol(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create BlumMod protocol")
	}
	blummodfs, err := fiatshamir.NewCompiler(blummodInteractiveProtocol)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create Fiat-Shamir compiler for BlumMod protocol")
	}

	paillierKeyLen, err := cggmp21.PaillierKeyLength(curve)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot determine Paillier key length")
	}
	params, err := cggmp21.NewParameters(curve, paillierKeyLen)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create CGGMP21 parameters")
	}

	return &Participant[P, B, S]{
		ctx:          ctx,
		curve:        curve,
		baseShard:    baseShard,
		params:       params,
		prng:         prng,
		round:        1,
		subsetQuorum: subsetQuorum,
		state: state[P, B, S]{ //nolint:exhaustruct // state is lazy initialised
			prmfs:              prmfs,
			prmVerifierCtx:     make(map[sharing.ID]*session.Context, ctx.Quorum().Size()-1),
			commitmentKey:      commitmentKey,
			blummodfs:          blummodfs,
			blummodVerifierCtx: make(map[sharing.ID]*session.Context, ctx.Quorum().Size()-1),
			facVerifierCtx:     make(map[sharing.ID]*session.Context, ctx.Quorum().Size()-1),

			rid: make([]byte, params.Kappa()/8),

			receivedVjs:                        make(map[sharing.ID]hashcom.Commitment, ctx.Quorum().Size()-1),
			receivedPaillierPublicKeys:         make(map[sharing.ID]*paillier.PublicKey, ctx.Quorum().Size()-1),
			receivedRingPedersenCommitmentKeys: make(map[sharing.ID]*intcom.CommitmentKey, ctx.Quorum().Size()-1),
		},
	}, nil
}

// SharingID returns the sharing identifier of the local participant.
func (p *Participant[P, B, S]) SharingID() sharing.ID {
	return p.baseShard.Share().ID()
}
