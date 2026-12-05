package dkls23

import (
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/hashing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/network"
	sigecdsa "github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

// Cosigner is what a cosigning aggregator needs from a signing participant
// of either instantiation: the suite and public key it signs under, the
// quorum of the session and, once it has produced its partial signature, the
// aggregated nonce point R it computed itself.
type Cosigner[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] interface {
	Suite() *sigecdsa.Suite[P, B, S]
	PublicKey() *sigecdsa.PublicKey[P, B, S]
	Quorum() network.Quorum
	// Nonce returns the aggregated nonce point R of the session; it fails
	// until the cosigner has produced its partial signature.
	Nonce() (P, error)
}

// Aggregator combines DKLs23 partial signatures into an ECDSA signature. It
// performs the two output checks of the refined protocol of Segev26 (eprint
// 2026/929, Step 4): the nonce-consistency check, that every partial
// signature carries the same aggregated nonce point R, and the
// sign-consistency check, that the signature reconstructs that R and not its
// negation. Without them a computationally unbounded adversary can make two
// honest parties output different valid signatures, which no ideal signing
// functionality can simulate. A cosigning aggregator knows R from its own
// session and attributes a failed nonce check to its sender; a non-cosigning
// one can only require that the partial signatures agree with each other.
type Aggregator[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	suite     *sigecdsa.Suite[P, B, S]
	publicKey *sigecdsa.PublicKey[P, B, S]

	quorum network.Quorum
	nonce  P
}

// NewAggregator creates an aggregator for a party outside the signing
// session, which holds no state of it.
func NewAggregator[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](suite *sigecdsa.Suite[P, B, S], publicKey *sigecdsa.PublicKey[P, B, S]) (*Aggregator[P, B, S], error) {
	if suite == nil || publicKey == nil {
		return nil, ErrNil.WithMessage("suite or public key")
	}
	return &Aggregator[P, B, S]{ //nolint:exhaustruct // quorum and nonce belong to the cosigning aggregator.
		suite:     suite,
		publicKey: publicKey,
	}, nil
}

// NewCosigningAggregator creates the aggregator of a cosigner that has
// produced its partial signature. It takes the quorum and the nonce point R
// from the cosigner, so a partial signature that carries a different R is an
// identifiable abort attributed to its sender. A missing partial signature is
// a plain error: the party may have aborted honestly on a pairwise failure
// with a third party (DKLs23 Protocol 3.6, step 9), so nobody is blamed.
func NewCosigningAggregator[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](cosigner Cosigner[P, B, S]) (*Aggregator[P, B, S], error) {
	if utils.IsNil(cosigner) {
		return nil, ErrNil.WithMessage("cosigner")
	}
	nonce, err := cosigner.Nonce()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cosigner cannot aggregate yet")
	}
	if utils.IsNil(nonce) || nonce.IsOpIdentity() || !nonce.IsTorsionFree() {
		return nil, ErrValidationFailed.WithMessage("invalid nonce")
	}
	quorum := cosigner.Quorum()
	if quorum == nil || quorum.Size() == 0 {
		return nil, ErrValidationFailed.WithMessage("empty quorum")
	}
	aggregator, err := NewAggregator(cosigner.Suite(), cosigner.PublicKey())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create aggregator")
	}
	aggregator.quorum = quorum
	aggregator.nonce = nonce
	return aggregator, nil
}

// IsCosigning reports whether the aggregator holds the session's nonce point R
// and can therefore attribute a failed nonce check.
func (a *Aggregator[P, B, S]) IsCosigning() bool {
	return !utils.IsNil(a.nonce)
}

// Aggregate combines the partial signatures, keyed by the identifier of the
// cosigner that produced them, into the signature on message.
func (a *Aggregator[P, B, S]) Aggregate(partialSignatures ds.Map[sharing.ID, *PartialSignature[P, B, S]], message []byte) (*sigecdsa.Signature[S], error) {
	if a == nil || partialSignatures == nil {
		return nil, ErrNil.WithMessage("aggregator or partial signatures")
	}
	if partialSignatures.Size() == 0 {
		return nil, ErrFailed.WithMessage("no partial signatures provided")
	}
	field := a.suite.ScalarField()
	u, w := field.Zero(), field.Zero()

	var nonce P
	if a.IsCosigning() {
		nonce = a.nonce
		for _, id := range slices.Sorted(a.quorum.Iter()) {
			partialSignature, ok := partialSignatures.Get(id)
			if !ok || partialSignature == nil {
				return nil, ErrValidationFailed.WithMessage("missing partial signature from %d", id)
			}
			// Nonce-consistency check (Segev26, Step 4a) against this party's own R.
			if !partialSignature.r.Equal(nonce) {
				return nil, base.ErrAbort.WithTag(base.IdentifiableAbortPartyIDTag, id).WithMessage("nonce mismatch in partial signature from %d", id)
			}
			u = u.Add(partialSignature.u)
			w = w.Add(partialSignature.w)
		}
		if partialSignatures.Size() != a.quorum.Size() {
			return nil, ErrValidationFailed.WithMessage("partial signatures from parties outside the quorum")
		}
	} else {
		for i, id := range slices.Sorted(slices.Values(partialSignatures.Keys())) {
			partialSignature, _ := partialSignatures.Get(id)
			if partialSignature == nil {
				return nil, ErrNil.WithMessage("partial signature from %d", id)
			}
			if i == 0 {
				nonce = partialSignature.r
			}
			// Nonce-consistency check (Segev26, Step 4a): without a nonce of its
			// own the aggregator can only require agreement, not attribute.
			if !partialSignature.r.Equal(nonce) {
				return nil, base.ErrAbort.WithMessage("partial signatures disagree on the nonce")
			}
			u = u.Add(partialSignature.u)
			w = w.Add(partialSignature.w)
		}
	}
	return finishAggregation(a.suite, a.publicKey, message, nonce, u, w)
}

// finishAggregation computes s = w/u, runs the sign-consistency check of
// Segev26 (Step 4c) against the agreed nonce, attaches the recovery
// identifier, normalises to low-s and verifies the signature (Step 4e).
func finishAggregation[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](suite *sigecdsa.Suite[P, B, S], publicKey *sigecdsa.PublicKey[P, B, S], message []byte, nonce P, u, w S) (*sigecdsa.Signature[S], error) {
	uInv, err := u.TryInv()
	if err != nil {
		return nil, errs.Join(base.ErrAbort, errs.Wrap(err)).WithMessage("cannot compute w/u")
	}
	s := w.Mul(uInv)

	rxi, err := nonce.AffineX()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot compute affine x")
	}
	rx, err := suite.ScalarField().FromWideBytes(rxi.Bytes())
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot convert to scalar")
	}

	// Sign-consistency check (Segev26, Step 4c): (r_x, s) and (r_x, −s) both
	// pass ECDSA verification, but only one of them reconstructs the agreed R;
	// a corrupt share that flips the sign would otherwise make honest parties
	// output different signatures. The check runs before the low-s
	// normalisation, which afterwards fixes the sign canonically.
	digest, err := hashing.Hash(suite.HashFunc(), message)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot hash message")
	}
	m, err := sigecdsa.DigestToScalar(suite.ScalarField(), digest)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot convert digest to scalar")
	}
	sInv, err := s.TryInv()
	if err != nil {
		return nil, errs.Join(base.ErrAbort, errs.Wrap(err)).WithMessage("signature scalar is zero")
	}
	reconstructed := suite.Curve().ScalarBaseMul(sInv.Mul(m)).Add(publicKey.Value().ScalarMul(sInv.Mul(rx)))
	if !reconstructed.Equal(nonce) {
		return nil, base.ErrAbort.WithMessage("sign-consistency check failed: the signature does not reconstruct the agreed nonce")
	}

	v, err := sigecdsa.ComputeRecoveryID(nonce)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not compute recovery id")
	}
	signature, err := sigecdsa.NewSignature(rx, s, &v)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create signature")
	}
	signature.Normalise()

	verifier, err := sigecdsa.NewVerifier(suite)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not create verifier")
	}
	if err := verifier.Verify(signature, publicKey, message); err != nil {
		return nil, errs.Join(base.ErrAbort, errs.Wrap(err)).WithMessage("signature is invalid")
	}

	return signature, nil
}
