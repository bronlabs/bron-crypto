package schnorr

import (
	"sync"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/scheme/kw/msp"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing/vss/feldman"
	mpcsig "github.com/bronlabs/bron-crypto/pkg/mpc/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike"
)

// MPCFriendlyVariant extends schnorrlike.PublicVariant with methods needed for MPC signing.
// It provides parity correction for nonces required by some Schnorr variants.
// Threshold signing never holds a full private key, so no key type appears here.
type MPCFriendlyVariant[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S], M schnorrlike.Message] interface {
	schnorrlike.PublicVariant[GE, S, M]
	CorrectPartialNonceParity(aggregatedNonceCommitment GE, nonce S) (GE, S, error)
	CorrectPartialNonceCommitmentParity(aggregatedNonceCommitment GE, partialNonceCommitment GE) (GE, error)
}

// MPCFriendlySigningVariant is a full schnorrlike.Variant that is also MPC-friendly:
// the variant type of a scheme usable both for single-party and threshold signing.
type MPCFriendlySigningVariant[
	SK signatures.ECPrivateKey[SK, *schnorrlike.PublicKey[GE, S], GE, S],
	GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S], M schnorrlike.Message,
] interface {
	schnorrlike.Variant[SK, GE, S, M]
	MPCFriendlyVariant[GE, S, M]
}

// MPCFriendlyScheme extends schnorrlike.Scheme with MPC signing capabilities.
// It provides a partial signature verifier for validating individual party contributions.
type MPCFriendlyScheme[
	VR MPCFriendlySigningVariant[SK, GE, S, M],
	SK signatures.ECPrivateKey[SK, *schnorrlike.PublicKey[GE, S], GE, S],
	GE algebra.PrimeGroupElement[GE, S],
	S algebra.PrimeFieldElement[S],
	M schnorrlike.Message,
	KG signatures.KeyGenerator[SK, *schnorrlike.PublicKey[GE, S]],
	SG schnorrlike.Signer[VR, SK, GE, S, M],
	VF schnorrlike.Verifier[VR, GE, S, M],
] interface {
	schnorrlike.Scheme[VR, SK, GE, S, M, KG, SG, VF]
	PartialSignatureVerifier(
		fullPublicKey *schnorrlike.PublicKey[GE, S],
		opts ...signatures.VerifierOption[VF, *schnorrlike.PublicKey[GE, S], M, *schnorrlike.Signature[GE, S]],
	) (schnorrlike.Verifier[VR, GE, S, M], error) // making batch verification etc is not objective here, so won't return VF
}

// PublicMaterial contains public information for MPC Schnorr signature verification.
type PublicMaterial[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	mpc.BasePublicMaterial[E, S]

	pk     *schnorrlike.PublicKey[E, S]
	pkOnce sync.Once
}

// PublicKey returns the aggregate public key as a schnorrlike.PublicKey.
// Returns nil if the receiver is nil or if the underlying public key value is invalid.
func (pm *PublicMaterial[E, S]) PublicKey() *schnorrlike.PublicKey[E, S] {
	if pm == nil {
		return nil
	}
	pm.pkOnce.Do(func() {
		pm.pk, _ = schnorrlike.NewPublicKey(pm.PublicKeyValue())
	})
	return pm.pk
}

// Shard represents a party's secret key share for MPC Schnorr signing.
type Shard[
	E algebra.PrimeGroupElement[E, S],
	S algebra.PrimeFieldElement[S],
] struct {
	mpc.BaseShard[E, S]

	pk     *schnorrlike.PublicKey[E, S]
	pkOnce sync.Once
}

// PublicKeyMaterial returns the public material derived from this shard.
func (sh *Shard[E, S]) PublicKeyMaterial() *PublicMaterial[E, S] {
	return &PublicMaterial[E, S]{
		BasePublicMaterial: sh.BasePublicMaterial,
		pk:                 sh.pk,
		pkOnce:             sync.Once{},
	}
}

// PublicKey returns the aggregate public key as a schnorrlike.PublicKey.
// Returns nil if the receiver is nil or if the underlying public key value is invalid.
func (sh *Shard[E, S]) PublicKey() *schnorrlike.PublicKey[E, S] {
	if sh == nil {
		return nil
	}
	sh.pkOnce.Do(func() {
		sh.pk, _ = schnorrlike.NewPublicKey(sh.PublicKeyValue())
	})
	return sh.pk
}

// Equal returns true if this shard equals another shard.
func (sh *Shard[E, S]) Equal(other mpcsig.Shard[*schnorrlike.PublicKey[E, S], *feldman.Share[S]]) bool {
	o, ok := other.(*Shard[E, S])
	return ok && sh.BaseShard.Equal(&o.BaseShard)
}

// NewShard creates a new Schnorr shard from a Feldman share, verification vector, and MSP.
func NewShard[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](
	share *feldman.Share[S],
	fv *feldman.VerificationVector[E, S],
	mspMatrix *msp.MSP[S],
) (*Shard[E, S], error) {
	bs, err := mpc.NewBaseShard(share, fv, mspMatrix)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create base shard")
	}
	df, err := feldman.NewLiftedDealerFunc(fv, mspMatrix)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create lifted dealer function")
	}
	pk, err := schnorrlike.NewPublicKey(df.LiftedSecret().Value())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create public key from verification vector")
	}
	return &Shard[E, S]{BaseShard: *bs, pk: pk, pkOnce: sync.Once{}}, nil
}

var (
	// ErrInvalidArgument is returned when an input is invalid or inconsistent.
	ErrInvalidArgument = errs.New("invalid argument")
)
