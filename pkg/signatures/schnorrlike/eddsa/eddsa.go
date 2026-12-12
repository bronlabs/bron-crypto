package eddsa

import (
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/algebrautils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/hashing"
	mpcschnorr "github.com/bronlabs/bron-crypto/pkg/mpc/signatures/schnorr"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike"
)

type (
	// Message is a byte slice to be signed.
	Message = []byte
	// PublicKey is an EdDSA public key A = [s]B in the prime-order subgroup.
	PublicKey[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] = schnorrlike.PublicKey[GE, S]
	// Signature is an EdDSA signature (R, S).
	Signature[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] = schnorrlike.Signature[GE, S]

	// KeyGeneratorOption configures key generation behaviour.
	KeyGeneratorOption[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] = signatures.KeyGeneratorOption[*KeyGenerator[GE, S], *PrivateKey[GE, S], *PublicKey[GE, S]]
	// SignerOption configures signing behaviour.
	SignerOption[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] = signatures.SignerOption[*Signer[GE, S], Message, *Signature[GE, S]]
	// VerifierOption configures verification behaviour.
	VerifierOption[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] = signatures.VerifierOption[*Verifier[GE, S], *PublicKey[GE, S], Message, *Signature[GE, S]]
)

const (
	// Ed25519VariantType identifies the Ed25519 suite.
	Ed25519VariantType schnorrlike.VariantType = "Ed25519"
	// Ed448VariantType identifies the Ed448 suite.
	Ed448VariantType schnorrlike.VariantType = "Ed448"

	maxContextSize = 255
)

// Suite fixes the parameters of one EdDSA instantiation (RFC 8032, Section 5):
// the curve parameters and the domain separation prefix.
type Suite[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	variantType schnorrlike.VariantType
	params      *curveParams[GE, S]
	dom         []byte
}

// Ed25519 returns the pure Ed25519 suite (RFC 8032, Section 5.1): SHA-512,
// 32-byte seeds and no domain separation prefix.
func Ed25519() *Suite[*edwards25519.PrimeSubGroupPoint, *edwards25519.Scalar] {
	return &Suite[*edwards25519.PrimeSubGroupPoint, *edwards25519.Scalar]{
		variantType: Ed25519VariantType,
		params:      ed25519Params(),
		dom:         nil,
	}
}

// Ed448 returns the pure Ed448 suite (RFC 8032, Section 5.2) for a context of
// at most 255 bytes: SHAKE256 with 114-byte output, 57-byte seeds and the
// prefix dom4(0, context).
func Ed448(context []byte) (*Suite[*edwards448.PrimeSubGroupPoint, *edwards448.Scalar], error) {
	if len(context) > maxContextSize {
		return nil, signatures.ErrInvalidArgument.WithMessage("context is longer than 255 bytes")
	}
	return &Suite[*edwards448.PrimeSubGroupPoint, *edwards448.Scalar]{
		variantType: Ed448VariantType,
		params:      ed448Params(),
		dom:         slices.Concat([]byte("SigEd448"), []byte{0x00, byte(len(context))}, context),
	}, nil
}

// SeedSize returns the private key seed length b/8 in bytes.
func (su *Suite[GE, S]) SeedSize() int {
	return su.params.seedSize
}

// SignatureSize returns the serialised signature length in bytes.
func (su *Suite[GE, S]) SignatureSize() int {
	return su.params.group.ElementSize() + su.params.seedSize
}

// hashToScalar interprets H(inputs) as a little-endian integer reduced modulo L.
func (su *Suite[GE, S]) hashToScalar(inputs ...[]byte) (S, error) {
	digest, err := hashing.Hash(su.params.hashFunc, inputs...)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot hash")
	}
	s, err := su.params.sf.FromBytesBEReduce(sliceutils.Reversed(digest))
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot reduce digest")
	}
	return s, nil
}

// encodeScalar encodes s little-endian, zero-padded to b/8 bytes.
func (su *Suite[GE, S]) encodeScalar(s S) []byte {
	out := make([]byte, su.params.seedSize)
	copy(out, sliceutils.Reversed(s.Bytes()))
	return out
}

// decodeScalar decodes a little-endian b/8-byte scalar, rejecting values that
// are not below L or carry non-zero padding, so every scalar has one encoding.
func (su *Suite[GE, S]) decodeScalar(data []byte) (S, error) {
	if len(data) != su.params.seedSize {
		return *new(S), signatures.ErrSerialization.WithMessage("invalid scalar length")
	}
	size := su.params.sf.ElementSize()
	for _, b := range data[size:] {
		if b != 0 {
			return *new(S), signatures.ErrSerialization.WithMessage("scalar is not canonical")
		}
	}
	s, err := su.params.sf.FromBytes(sliceutils.Reversed(data[:size]))
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("scalar is not canonical")
	}
	return s, nil
}

// NewScheme creates an EdDSA scheme for the suite. Seeded keys sign
// deterministically and never use the PRNG. Scalar keys draw b/8 bytes from it
// per signature and mix them with the secret scalar into the nonce prefix; the
// PRNG should be cryptographically secure, but a weak one only makes such
// signatures deterministic rather than exposing the key.
func NewScheme[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]](suite *Suite[GE, S], prng io.Reader) (*Scheme[GE, S], error) {
	if suite == nil {
		return nil, signatures.ErrInvalidArgument.WithMessage("suite is nil")
	}
	if prng == nil {
		return nil, signatures.ErrInvalidArgument.WithMessage("prng is nil")
	}
	return &Scheme[GE, S]{
		variant: &Variant[GE, S]{suite: suite},
		prng:    prng,
	}, nil
}

// Scheme is the EdDSA signature scheme of one suite.
type Scheme[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	variant *Variant[GE, S]
	prng    io.Reader
}

// Name returns the signature scheme identifier ("SchnorrLike").
func (*Scheme[GE, S]) Name() signatures.Name {
	return schnorrlike.Name
}

// Variant returns the EdDSA variant of this scheme.
func (s *Scheme[GE, S]) Variant() *Variant[GE, S] {
	return s.variant
}

// Suite returns the suite parameters of this scheme.
func (s *Scheme[GE, S]) Suite() *Suite[GE, S] {
	return s.variant.suite
}

// Keygen creates a key generator. By default it samples seeds and expands them
// per RFC 8032; see WithScalarKeys.
func (s *Scheme[GE, S]) Keygen(opts ...KeyGeneratorOption[GE, S]) (*KeyGenerator[GE, S], error) {
	out := &KeyGenerator[GE, S]{params: s.variant.suite.params, scalarKeys: false}
	for _, opt := range opts {
		if err := opt(out); err != nil {
			return nil, errs.Wrap(err).WithMessage("key generator option failed")
		}
	}
	return out, nil
}

// Signer creates a signer. A seeded key signs deterministically; a scalar key
// draws nonces from the scheme PRNG.
func (s *Scheme[GE, S]) Signer(privateKey *PrivateKey[GE, S], opts ...SignerOption[GE, S]) (*Signer[GE, S], error) {
	if privateKey == nil {
		return nil, signatures.ErrInvalidArgument.WithMessage("private key is nil")
	}
	verifier, err := s.Verifier()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("verifier creation failed")
	}
	out := &Signer[GE, S]{
		sg: schnorrlike.SignerTrait[*Variant[GE, S], *PrivateKey[GE, S], GE, S, Message]{
			Sk:       privateKey,
			V:        s.variant,
			Verifier: verifier,
		},
		prng: s.prng,
	}
	for _, opt := range opts {
		if err := opt(out); err != nil {
			return nil, errs.Wrap(err).WithMessage("signer option failed")
		}
	}
	return out, nil
}

// Verifier creates a verifier.
func (s *Scheme[GE, S]) Verifier(opts ...VerifierOption[GE, S]) (*Verifier[GE, S], error) {
	out := &Verifier[GE, S]{
		VerifierTrait: schnorrlike.VerifierTrait[*Variant[GE, S], GE, S, Message]{
			V:                          s.variant,
			ChallengePublicKey:         nil,
			ResponseOperatorIsNegative: false,
		},
	}
	for _, opt := range opts {
		if err := opt(out); err != nil {
			return nil, errs.Wrap(err).WithMessage("verifier option failed")
		}
	}
	return out, nil
}

// PartialSignatureVerifier creates a verifier for threshold/partial signatures,
// which computes the challenge from the aggregate public key.
func (s *Scheme[GE, S]) PartialSignatureVerifier(
	publicKey *PublicKey[GE, S],
	opts ...VerifierOption[GE, S],
) (schnorrlike.Verifier[*Variant[GE, S], GE, S, Message], error) {
	if publicKey == nil {
		return nil, signatures.ErrInvalidArgument.WithMessage("public key is nil")
	}
	verifier, err := s.Verifier(opts...)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("verifier creation failed")
	}
	verifier.ChallengePublicKey = publicKey
	return verifier, nil
}

// NewSignatureFromBytes decodes R || S. R must encode a point of the prime-order
// subgroup and S must be a canonical scalar below L.
func (s *Scheme[GE, S]) NewSignatureFromBytes(data []byte) (*Signature[GE, S], error) {
	suite := s.variant.suite
	if len(data) != suite.SignatureSize() {
		return nil, signatures.ErrSerialization.WithMessage("invalid signature length")
	}
	pointSize := suite.params.group.ElementSize()
	r, err := suite.params.group.FromBytes(data[:pointSize])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot decode R")
	}
	sc, err := suite.decodeScalar(data[pointSize:])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot decode S")
	}
	signature, err := schnorrlike.NewSignature(*new(S), r, sc)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create signature")
	}
	return signature, nil
}

// NewPublicKeyFromBytes decodes a public key, rejecting the identity and points
// outside the prime-order subgroup.
func (s *Scheme[GE, S]) NewPublicKeyFromBytes(data []byte) (*PublicKey[GE, S], error) {
	point, err := s.variant.suite.params.group.FromBytes(data)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot decode public key")
	}
	pk, err := schnorrlike.NewPublicKey(point)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid public key")
	}
	return pk, nil
}

// WithScalarKeys makes Generate produce scalar keys, which sign with random
// nonces, instead of seeded keys. GenerateWithSeed is unaffected.
func WithScalarKeys[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]]() KeyGeneratorOption[GE, S] {
	return func(kg *KeyGenerator[GE, S]) error {
		kg.scalarKeys = true
		return nil
	}
}

// KeyGenerator creates EdDSA key pairs: seeded keys from random or supplied
// seeds, or scalar keys when configured with WithScalarKeys.
type KeyGenerator[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	params     *curveParams[GE, S]
	scalarKeys bool
}

// Generate samples a key pair from prng: a b/8-byte seed expanded per RFC 8032,
// or a uniformly random non-zero scalar when configured with WithScalarKeys.
func (kg *KeyGenerator[GE, S]) Generate(prng io.Reader) (sk *PrivateKey[GE, S], pk *PublicKey[GE, S], err error) {
	if prng == nil {
		return nil, nil, signatures.ErrInvalidArgument.WithMessage("prng is nil")
	}
	if kg.scalarKeys {
		return kg.generateScalarKey(prng)
	}
	seed := make([]byte, kg.params.seedSize)
	if _, err := io.ReadFull(prng, seed); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample seed")
	}
	return kg.GenerateWithSeed(seed)
}

func (kg *KeyGenerator[GE, S]) generateScalarKey(prng io.Reader) (sk *PrivateKey[GE, S], pk *PublicKey[GE, S], err error) {
	scalar, err := algebrautils.RandomNonIdentity(kg.params.sf, prng)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot sample scalar")
	}
	sk, err = NewPrivateKey[GE, S](scalar)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot create private key")
	}
	pk = sk.PublicKey()
	return sk, pk, nil
}

// GenerateWithSeed expands a b/8-byte seed per RFC 8032 into a seeded key.
func (kg *KeyGenerator[GE, S]) GenerateWithSeed(ikm []byte) (sk *PrivateKey[GE, S], pk *PublicKey[GE, S], err error) {
	sk, err = kg.params.expandSeed(ikm)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot derive key from seed")
	}
	pk = sk.PublicKey()
	return sk, pk, nil
}

// Signer produces EdDSA signatures: deterministic for a seeded key and with
// random nonces for a scalar key.
type Signer[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	sg   schnorrlike.SignerTrait[*Variant[GE, S], *PrivateKey[GE, S], GE, S, Message]
	prng io.Reader
}

// Sign creates a signature on the message.
// Concurrent calls are safe provided the PRNG is concurrency-safe and the key and messages are not mutated.
func (sg *Signer[GE, S]) Sign(message Message) (*Signature[GE, S], error) {
	sig, err := sg.sg.Sign(message, sg.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to sign message")
	}
	return sig, nil
}

// Variant returns the EdDSA variant used by this signer.
func (sg *Signer[GE, S]) Variant() *Variant[GE, S] {
	return sg.sg.V
}

// Verifier validates EdDSA signatures with the equation [S]B = R + [k]A.
type Verifier[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	schnorrlike.VerifierTrait[*Variant[GE, S], GE, S, Message]
}

// Variant returns the EdDSA variant used by this verifier.
func (v *Verifier[GE, S]) Variant() *Variant[GE, S] {
	return v.V
}

func _[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]]() {
	var (
		_ schnorrlike.Scheme[*Variant[GE, S], *PrivateKey[GE, S], GE, S, Message, *KeyGenerator[GE, S], *Signer[GE, S], *Verifier[GE, S]]           = (*Scheme[GE, S])(nil)
		_ mpcschnorr.MPCFriendlyScheme[*Variant[GE, S], *PrivateKey[GE, S], GE, S, Message, *KeyGenerator[GE, S], *Signer[GE, S], *Verifier[GE, S]] = (*Scheme[GE, S])(nil)
		_ signatures.ExtendedKeyGenerator[*PrivateKey[GE, S], *PublicKey[GE, S]]                                                                    = (*KeyGenerator[GE, S])(nil)
		_ signatures.BatchVerifier[*PublicKey[GE, S], Message, *Signature[GE, S]]                                                                   = (*Verifier[GE, S])(nil)
	)
}
