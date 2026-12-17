package dkg

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/lindell17"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierecdsa"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/pdl"
	"github.com/bronlabs/bron-crypto/pkg/proofs/prm"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
	"github.com/bronlabs/bron-crypto/pkg/transcripts"
)

const (
	// DefaultPaillierKeyLen is the minimum Paillier modulus length used in production.
	DefaultPaillierKeyLen = base.IFCKeyLength

	transcriptLabel         = "BRON_CRYPTO_LINDELL17_DKG-"
	quorumLabel             = "BRON_CRYPTO_LINDELL17_DKG_QUORUM-"
	publicKeyLabel          = "BRON_CRYPTO_LINDELL17_DKG_PUBLIC_KEY-"
	verificationVectorLabel = "BRON_CRYPTO_LINDELL17_DKG_VERIFICATION_VECTOR-"
	publicShareLabel        = "BRON_CRYPTO_LINDELL17_DKG_PUBLIC_SHARE-"
	rangeParametersLabel    = "BRON_CRYPTO_LINDELL17_DKG_RANGE_PARAMETERS-"
	proverLabel             = "BRON_CRYPTO_LINDELL17_DKG_PROVER-"
	rowLabel                = "BRON_CRYPTO_LINDELL17_DKG_ROW-"
	commitmentKeyLabel      = "BRON_CRYPTO_LINDELL17_DKG_COMMITMENT_KEY-"
	paillierKeyLabel        = "BRON_CRYPTO_LINDELL17_DKG_PAILLIER_KEY-"
	ciphertextLabel         = "BRON_CRYPTO_LINDELL17_DKG_CIPHERTEXT-"
	invalidRoundMessage     = "running round %d but participant expected round %d"
)

// Participant runs the Lindell17 auxiliary-information DKG. It proves a
// Paillier encryption of every component of the local MSP share and the
// validity of its integer-commitment parameters in one broadcast, verifies
// the broadcasts of every other participant and keeps the material of its
// qualified peers.
type Participant[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	ctx            *session.Context
	round          network.Round
	paillierKeyLen int
	prng           io.Reader
	curve          ecdsa.Curve[P, B, S]
	baseShard      *mpc.BaseShard[P, S]
	rangeParams    *pdl.Parameters[P, S]
	prmScheme      compiler.NonInteractiveProtocol[*prm.Statement, *prm.Witness]
	state          *state[P, B, S]
}

// state holds the local Paillier secret key, which is trapdoor material, the
// local broadcast, and the material received from qualified peers.
type state[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	myPaillierSk            *paillier.SecretKey
	myBroadcast             *Round1Broadcast[P, B, S]
	theirPaillierPublicKeys map[sharing.ID]*paillier.PublicKey
	theirCommitmentKeys     map[sharing.ID]*intcom.CommitmentKey
	theirEncryptedShares    map[sharing.ID][]*paillier.Ciphertext
}

// NewParticipant constructs a DKG participant. The session quorum must be the
// complete MSP shareholder set: this protocol generates auxiliary information
// for every shareholder, not only for a signing quorum. In production,
// paillierKeyLen must be at least DefaultPaillierKeyLen. The PRNG must be
// cryptographically secure. All participants in one session must use the
// same paillierKeyLen.
//
// The constructor ratchets the session transcript: it binds the protocol,
// the session, the curve, the quorum, the aggregate public key, the
// verification vector and every shareholder's public share components, and
// then derives the Paillier range argument parameters from the result. Every
// proof of the protocol is bound to that state.
func NewParticipant[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	ctx *session.Context,
	baseShard *mpc.BaseShard[P, S],
	paillierKeyLen int,
	curve ecdsa.Curve[P, B, S],
	prng io.Reader,
) (*Participant[P, B, S], error) {
	if prng == nil {
		return nil, ErrInvalidArgument.WithMessage("prng must not be nil")
	}
	if ctx == nil {
		return nil, ErrInvalidArgument.WithMessage("context must not be nil")
	}
	if baseShard == nil {
		return nil, ErrInvalidArgument.WithMessage("base shard must not be nil")
	}
	if curve == nil {
		return nil, ErrInvalidArgument.WithMessage("curve must not be nil")
	}
	if baseShard.Share().ID() != ctx.HolderID() {
		return nil, ErrInvalidArgument.WithMessage("sharing id must match context id")
	}
	if !baseShard.MSP().Shareholders().Equal(ctx.Quorum()) {
		return nil, ErrInvalidArgument.WithMessage("context quorum must equal the MSP shareholder set")
	}
	if !testing.Testing() && paillierKeyLen < base.IFCKeyLength {
		return nil, ErrInvalidArgument.WithMessage("Paillier key length must be at least %d bits", base.IFCKeyLength)
	}
	if paillierKeyLen < 1 {
		return nil, ErrInvalidArgument.WithMessage("Paillier key length must be positive")
	}

	if err := bindBaseShard(ctx, baseShard, curve); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot bind the base shard to the session transcript")
	}
	orderBits := curve.ScalarField().BitLen()
	rangeParams, err := pdl.ExtractParameters(
		ctx.Transcript(),
		rangeParametersLabel,
		curve,
		lindell17.RangeDigitBits,
		lindell17.RangeDigitCount(orderBits),
	)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive the range argument parameters")
	}
	prmProtocol, err := prm.NewProtocol(prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the commitment-parameters protocol")
	}
	prmScheme, err := compiler.Compile(fiatshamir.Name, prmProtocol, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compile the commitment-parameters protocol")
	}

	return &Participant[P, B, S]{
		ctx:            ctx,
		round:          1,
		paillierKeyLen: paillierKeyLen,
		prng:           prng,
		curve:          curve,
		baseShard:      baseShard,
		rangeParams:    rangeParams,
		prmScheme:      prmScheme,
		state: &state[P, B, S]{
			myPaillierSk:            nil,
			myBroadcast:             nil,
			theirPaillierPublicKeys: make(map[sharing.ID]*paillier.PublicKey, ctx.Quorum().Size()-1),
			theirCommitmentKeys:     make(map[sharing.ID]*intcom.CommitmentKey, ctx.Quorum().Size()-1),
			theirEncryptedShares:    make(map[sharing.ID][]*paillier.Ciphertext, ctx.Quorum().Size()-1),
		},
	}, nil
}

// bindBaseShard appends the public material every proof refers to: the
// quorum, the aggregate public key, the verification vector and the lifted
// public share components of every shareholder in order.
func bindBaseShard[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	ctx *session.Context,
	baseShard *mpc.BaseShard[P, S],
	curve ecdsa.Curve[P, B, S],
) error {
	tape := ctx.Transcript()
	tape.AppendDomainSeparator(fmt.Sprintf("%s_%x_%s", transcriptLabel, ctx.SessionID(), curve.Name()))
	tape.AppendBytes(quorumLabel, lindell17.QuorumBytes(ctx.Quorum())...)
	tape.AppendBytes(publicKeyLabel, baseShard.PublicKeyValue().ToCompressed())
	verificationVector, err := baseShard.VerificationVector().MarshalCBOR()
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot serialise the verification vector")
	}
	tape.AppendBytes(verificationVectorLabel, verificationVector)
	for id := range ctx.AllPartiesOrdered() {
		publicShare, ok := baseShard.PublicKeyShares().Get(id)
		if !ok || publicShare == nil {
			return ErrMissing.WithMessage("could not find public key share for participant %d", id)
		}
		encoded := make([][]byte, 0, len(publicShare.Value())+1)
		encoded = append(encoded, idBytes(id))
		for _, point := range publicShare.Value() {
			encoded = append(encoded, point.ToCompressed())
		}
		tape.AppendBytes(publicShareLabel, encoded...)
	}
	return nil
}

// SharingID returns the participant sharing identifier.
func (p *Participant[P, B, S]) SharingID() sharing.ID {
	return p.ctx.HolderID()
}

func (p *Participant[P, B, S]) shareRows(id sharing.ID) []int {
	rows, ok := p.baseShard.MSP().HoldersToRows().Get(id)
	if !ok {
		return nil
	}
	return slices.Sorted(rows.Iter())
}

// keyProofTranscript derives the transcript of proverID's Paillier-key
// validity proof from the ratcheted session transcript.
func (p *Participant[P, B, S]) keyProofTranscript(proverID sharing.ID) transcripts.Transcript {
	tape := p.ctx.Transcript().Clone()
	tape.AppendBytes(proverLabel, idBytes(proverID))
	return tape
}

// componentProofTranscript derives the transcript of proverID's PDL proof for
// the given MSP row from the ratcheted session transcript.
func (p *Participant[P, B, S]) componentProofTranscript(proverID sharing.ID, row int) transcripts.Transcript {
	tape := p.keyProofTranscript(proverID)
	tape.AppendBytes(rowLabel, binary.BigEndian.AppendUint64(nil, uint64(row)))
	return tape
}

// commitmentKeyProofContext derives the session context of proverID's
// integer-commitment parameters proof from the ratcheted session transcript.
func (p *Participant[P, B, S]) commitmentKeyProofContext(proverID sharing.ID) *session.Context {
	ctx := p.ctx.Clone()
	ctx.Transcript().AppendBytes(proverLabel, idBytes(proverID))
	ctx.Transcript().AppendBytes(commitmentKeyLabel, idBytes(proverID))
	return ctx
}

// signingProtocol instantiates the partial-signature proof under the given
// integer-commitment parameters for a primary with componentCount encrypted
// components, so that the primary's Paillier modulus can be checked against
// the bound signing needs.
func (p *Participant[P, B, S]) signingProtocol(commitmentKey *intcom.CommitmentKey, componentCount int) (*paillierecdsa.Protocol[P, S], error) {
	keyBound, err := lindell17.KeyBound(p.curve.ScalarField(), componentCount)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute the key bound")
	}
	protocol, err := paillierecdsa.NewProtocol[P, S](p.curve, p.curve.ScalarField(), commitmentKey, keyBound, p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot instantiate the partial-signature proof")
	}
	return protocol, nil
}

func idBytes(id sharing.ID) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(id))
}
