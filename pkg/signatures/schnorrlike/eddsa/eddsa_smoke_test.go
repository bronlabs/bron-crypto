package eddsa_test

import (
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448"
	mpcschnorr "github.com/bronlabs/bron-crypto/pkg/mpc/signatures/schnorr"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike/eddsa"
)

type (
	ed25519Point  = *edwards25519.PrimeSubGroupPoint
	ed25519Scalar = *edwards25519.Scalar
	ed448Point    = *edwards448.PrimeSubGroupPoint
	ed448Scalar   = *edwards448.Scalar
)

var (
	_ signatures.Scheme[
		*eddsa.PrivateKey[ed25519Point, ed25519Scalar], *eddsa.PublicKey[ed25519Point, ed25519Scalar],
		eddsa.Message, *eddsa.Signature[ed25519Point, ed25519Scalar],
		*eddsa.KeyGenerator[ed25519Point, ed25519Scalar], *eddsa.Signer[ed25519Point, ed25519Scalar], *eddsa.Verifier[ed25519Point, ed25519Scalar],
	] = (*eddsa.Scheme[ed25519Point, ed25519Scalar])(nil)

	_ mpcschnorr.MPCFriendlyScheme[
		*eddsa.Variant[ed448Point, ed448Scalar], *eddsa.PrivateKey[ed448Point, ed448Scalar], ed448Point, ed448Scalar, eddsa.Message,
		*eddsa.KeyGenerator[ed448Point, ed448Scalar], *eddsa.Signer[ed448Point, ed448Scalar], *eddsa.Verifier[ed448Point, ed448Scalar],
	] = (*eddsa.Scheme[ed448Point, ed448Scalar])(nil)

	_ mpcschnorr.MPCFriendlyVariant[ed448Point, ed448Scalar, eddsa.Message] = (*eddsa.Variant[ed448Point, ed448Scalar])(nil)

	_ signatures.ExtendedKeyGenerator[
		*eddsa.PrivateKey[ed448Point, ed448Scalar], *eddsa.PublicKey[ed448Point, ed448Scalar],
	] = (*eddsa.KeyGenerator[ed448Point, ed448Scalar])(nil)

	_ signatures.BatchVerifier[
		*eddsa.PublicKey[ed448Point, ed448Scalar], eddsa.Message, *eddsa.Signature[ed448Point, ed448Scalar],
	] = (*eddsa.Verifier[ed448Point, ed448Scalar])(nil)
)
