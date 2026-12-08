package eddsa

import (
	"hash"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/hashing"
	mpcschnorr "github.com/bronlabs/bron-crypto/pkg/mpc/signatures/schnorr"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike"
)

// Variant implements the EdDSA signing equations of RFC 8032 on top of a Suite.
// It holds only fixed suite parameters and may be shared by signers.
type Variant[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	suite *Suite[GE, S]
}

// Type returns the suite identifier ("Ed25519" or "Ed448").
func (v *Variant[GE, S]) Type() schnorrlike.VariantType {
	return v.suite.variantType
}

// HashFunc returns the constructor of the suite hash H with 2b bits of output.
func (v *Variant[GE, S]) HashFunc() func() hash.Hash {
	return v.suite.params.hashFunc
}

// ComputeNonceCommitment derives the nonce r = H(dom || prefix || M) mod L and
// the commitment R = [r]B (RFC 8032, Sections 5.1.6 and 5.2.6, steps 2 and 3).
// For a seeded key the prefix is its nonce key, which makes signatures
// deterministic as in RFC 8032, and prng is ignored. A scalar key has no nonce
// key; its prefix is the first b/8 bytes of H(s || rho), where s is the secret
// scalar and rho is b/8 bytes from prng, so a weak or repeating prng degrades to
// deterministic nonces instead of exposing the key.
func (v *Variant[GE, S]) ComputeNonceCommitment(privateKey *PrivateKey[GE, S], message Message, prng io.Reader) (R GE, k S, err error) {
	if privateKey == nil || utils.IsNil(privateKey.Value()) {
		return *new(GE), *new(S), signatures.ErrInvalidArgument.WithMessage("private key is nil")
	}
	prefix := privateKey.NonceKey()
	switch {
	case prefix != nil && len(prefix) != v.suite.params.seedSize:
		return *new(GE), *new(S), signatures.ErrInvalidArgument.WithMessage("nonce key has an invalid length")
	case prefix == nil && prng == nil:
		return *new(GE), *new(S), signatures.ErrInvalidArgument.WithMessage("private key has no nonce key and prng is nil")
	case prefix == nil:
		prefix, err = v.hedgedPrefix(privateKey, prng)
		if err != nil {
			return *new(GE), *new(S), errs.Wrap(err).WithMessage("cannot derive nonce prefix")
		}
	}
	k, err = v.suite.hashToScalar(v.suite.dom, prefix, message)
	if err != nil {
		return *new(GE), *new(S), errs.Wrap(err).WithMessage("cannot derive nonce")
	}
	if k.IsZero() {
		return *new(GE), *new(S), signatures.ErrFailed.WithMessage("nonce is zero")
	}
	return v.suite.params.group.ScalarBaseOp(k), k, nil
}

// hedgedPrefix returns H(s || rho)[:b/8] for a scalar key: the secret scalar s
// keeps the prefix unpredictable even if rho, the b/8 bytes read from prng, is not.
func (v *Variant[GE, S]) hedgedPrefix(privateKey *PrivateKey[GE, S], prng io.Reader) ([]byte, error) {
	rho := make([]byte, v.suite.params.seedSize)
	if _, err := io.ReadFull(prng, rho); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample randomness")
	}
	digest, err := hashing.Hash(v.suite.params.hashFunc, privateKey.Value().Bytes(), rho)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot hash")
	}
	return digest[:v.suite.params.seedSize], nil
}

// ComputeChallenge computes k = H(dom || R || A || M) mod L
// (RFC 8032, Sections 5.1.6 and 5.2.6, step 4).
func (v *Variant[GE, S]) ComputeChallenge(nonceCommitment, publicKeyValue GE, message Message) (S, error) {
	if utils.IsNil(nonceCommitment) || utils.IsNil(publicKeyValue) {
		return *new(S), signatures.ErrInvalidArgument.WithMessage("nonce commitment or public key is nil")
	}
	k, err := v.suite.hashToScalar(v.suite.dom, nonceCommitment.Bytes(), publicKeyValue.Bytes(), message)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot compute challenge")
	}
	return k, nil
}

// ComputeResponse computes S = r + k s mod L (RFC 8032, Sections 5.1.6 and 5.2.6, step 5).
func (*Variant[GE, S]) ComputeResponse(_ GE, privateKeyValue, nonce, challenge S) (S, error) {
	response, err := schnorrlike.ComputeGenericResponse(privateKeyValue, nonce, challenge, false)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot compute response")
	}
	return response, nil
}

// SerializeSignature encodes the signature as R || S, with S little-endian and
// padded to b/8 bytes (RFC 8032, Sections 5.1.6 and 5.2.6, step 6).
func (v *Variant[GE, S]) SerializeSignature(signature *Signature[GE, S]) ([]byte, error) {
	if signature == nil || utils.IsNil(signature.R) || utils.IsNil(signature.S) {
		return nil, signatures.ErrInvalidArgument.WithMessage("signature is nil or incomplete")
	}
	return slices.Concat(signature.R.Bytes(), v.suite.encodeScalar(signature.S)), nil
}

// CorrectPartialNonceParity is a no-op for EdDSA, which has no parity constraints.
// It returns the nonce unchanged together with its commitment.
func (v *Variant[GE, S]) CorrectPartialNonceParity(aggregatedNonceCommitment GE, nonce S) (correctedR GE, correctedK S, err error) {
	if utils.IsNil(aggregatedNonceCommitment) || utils.IsNil(nonce) {
		return *new(GE), *new(S), signatures.ErrInvalidArgument.WithMessage("aggregated nonce commitment or nonce is nil")
	}
	return v.suite.params.group.ScalarBaseOp(nonce), nonce, nil
}

// CorrectPartialNonceCommitmentParity is a no-op for EdDSA, which has no parity constraints.
func (*Variant[GE, S]) CorrectPartialNonceCommitmentParity(aggregatedNonceCommitment, partialNonceCommitment GE) (GE, error) {
	if utils.IsNil(aggregatedNonceCommitment) || utils.IsNil(partialNonceCommitment) {
		return *new(GE), signatures.ErrInvalidArgument.WithMessage("aggregated nonce commitment or partial nonce commitment is nil")
	}
	return partialNonceCommitment, nil
}

func _[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]]() {
	var (
		_ schnorrlike.Variant[*PrivateKey[GE, S], GE, S, Message]                  = (*Variant[GE, S])(nil)
		_ mpcschnorr.MPCFriendlyVariant[GE, S, Message]                            = (*Variant[GE, S])(nil)
		_ mpcschnorr.MPCFriendlySigningVariant[*PrivateKey[GE, S], GE, S, Message] = (*Variant[GE, S])(nil)
	)
}
