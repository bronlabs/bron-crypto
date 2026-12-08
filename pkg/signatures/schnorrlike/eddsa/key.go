package eddsa

import (
	"crypto/sha512"
	"hash"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards448"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/hashing"
	"github.com/bronlabs/bron-crypto/pkg/signatures"
	"github.com/bronlabs/bron-crypto/pkg/signatures/schnorrlike"
)

const (
	ed25519SeedSize = 32
	ed448SeedSize   = 57
	ed448HashSize   = 114
)

// ScalarField is the scalar field of a curve. Beyond the prime-field operations
// it prunes a hashed seed into a secret scalar and reduces hash outputs, which
// for Ed448 are wider than two field elements, modulo the group order.
type ScalarField[S algebra.PrimeFieldElement[S]] interface {
	algebra.PrimeField[S]
	FromClampedBytes([]byte) (S, error)
	FromBytesBEReduce([]byte) (S, error)
}

// curveParams are the context-independent RFC 8032 parameters of a curve: the
// prime-order group with base point B, its scalar field, the hash H with 2b
// bits of output and the seed length b/8. They are determined by the curve
// alone, which lets a key be expanded from its seed without a Suite.
type curveParams[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	group    algebra.PrimeGroup[GE, S]
	sf       ScalarField[S]
	hashFunc func() hash.Hash
	seedSize int
}

func ed25519Params() *curveParams[*edwards25519.PrimeSubGroupPoint, *edwards25519.Scalar] {
	return &curveParams[*edwards25519.PrimeSubGroupPoint, *edwards25519.Scalar]{
		group:    edwards25519.NewPrimeSubGroup(),
		sf:       edwards25519.NewScalarField(),
		hashFunc: sha512.New,
		seedSize: ed25519SeedSize,
	}
}

func ed448Params() *curveParams[*edwards448.PrimeSubGroupPoint, *edwards448.Scalar] {
	return &curveParams[*edwards448.PrimeSubGroupPoint, *edwards448.Scalar]{
		group:    edwards448.NewPrimeSubGroup(),
		sf:       edwards448.NewScalarField(),
		hashFunc: newShake256Hash(ed448HashSize),
		seedSize: ed448SeedSize,
	}
}

// curveParamsFor looks the parameters up by the point type.
func curveParamsFor[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]]() (*curveParams[GE, S], error) {
	var params any
	switch any(*new(GE)).(type) {
	case *edwards25519.PrimeSubGroupPoint:
		params = ed25519Params()
	case *edwards448.PrimeSubGroupPoint:
		params = ed448Params()
	default:
		return nil, signatures.ErrNotSupported.WithMessage("curve is not an EdDSA curve")
	}
	out, ok := params.(*curveParams[GE, S])
	if !ok {
		return nil, signatures.ErrNotSupported.WithMessage("scalar type does not match the curve")
	}
	return out, nil
}

// expandSeed expands a b/8-byte seed into a private key (RFC 8032, Sections 5.1.5
// and 5.2.5): the first half of H(seed) is pruned into the secret scalar and the
// second half, the prefix, becomes the nonce key.
func (cp *curveParams[GE, S]) expandSeed(seed []byte) (*PrivateKey[GE, S], error) {
	if len(seed) != cp.seedSize {
		return nil, signatures.ErrInvalidArgument.WithMessage("invalid seed length")
	}
	digest, err := hashing.Hash(cp.hashFunc, seed)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot hash seed")
	}
	scalar, err := cp.sf.FromClampedBytes(digest[:cp.seedSize])
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive secret scalar")
	}
	pk, err := schnorrlike.NewPublicKey(cp.group.ScalarBaseOp(scalar))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive public key")
	}
	base, err := schnorrlike.NewPrivateKey(scalar, pk)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create private key")
	}
	return &PrivateKey[GE, S]{
		PrivateKey: *base,
		seed:       slices.Clone(seed),
		nonceKey:   digest[cp.seedSize:],
	}, nil
}

// PrivateKey is an EdDSA private key in one of two forms. A seeded key was
// expanded from a seed (RFC 8032, Sections 5.1.5 and 5.2.5) and carries, next
// to the Schnorr scalar key, the seed and the prefix that keys nonce derivation;
// it signs deterministically as RFC 8032 specifies and serialises as its seed.
// A scalar key has neither, signs with random nonces and serialises as scalar
// and public key. All of it is secret.
type PrivateKey[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	schnorrlike.PrivateKey[GE, S]

	seed     []byte
	nonceKey []byte
}

// NewPrivateKey creates a scalar key from a non-zero scalar, deriving its public
// key A = [s]B. The key has no seed or nonce key, so signatures made with it use
// random nonces. Only the curves with EdDSA parameters (edwards25519 and
// edwards448) are accepted.
func NewPrivateKey[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]](scalar S) (*PrivateKey[GE, S], error) {
	if utils.IsNil(scalar) {
		return nil, signatures.ErrInvalidArgument.WithMessage("scalar is nil")
	}
	params, err := curveParamsFor[GE, S]()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create private key")
	}
	publicKey, err := schnorrlike.NewPublicKey(params.group.ScalarBaseOp(scalar))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot derive public key")
	}
	base, err := schnorrlike.NewPrivateKey(scalar, publicKey)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create private key")
	}
	return &PrivateKey[GE, S]{PrivateKey: *base, seed: nil, nonceKey: nil}, nil
}

// NewPrivateKeyFromSchnorrKey wraps a Schnorr scalar key into a scalar EdDSA key,
// the inverse of AsSchnorrKey. Signatures made with it use random nonces. Only
// the curves with EdDSA parameters are accepted, and the key's public key must
// match its scalar.
func NewPrivateKeyFromSchnorrKey[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]](key *schnorrlike.PrivateKey[GE, S]) (*PrivateKey[GE, S], error) {
	if key == nil || utils.IsNil(key.Value()) || key.PublicKey() == nil || utils.IsNil(key.PublicKey().Value()) {
		return nil, signatures.ErrInvalidArgument.WithMessage("key is nil or incomplete")
	}
	params, err := curveParamsFor[GE, S]()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create private key")
	}
	if !params.group.ScalarBaseOp(key.Value()).Equal(key.PublicKey().Value()) {
		return nil, signatures.ErrInvalidArgument.WithMessage("public key does not match the scalar")
	}
	return &PrivateKey[GE, S]{PrivateKey: *key, seed: nil, nonceKey: nil}, nil
}

// Seed returns the seed the key was expanded from, or nil for a scalar key.
// The returned slice is the key's own secret buffer and must not be modified.
func (sk *PrivateKey[GE, S]) Seed() []byte {
	return sk.seed
}

// NonceKey returns the RFC 8032 prefix, or nil for a scalar key.
// The returned slice is the key's own secret buffer and must not be modified.
func (sk *PrivateKey[GE, S]) NonceKey() []byte {
	return sk.nonceKey
}

// AsSchnorrKey returns the Schnorr scalar key this key extends.
func (sk *PrivateKey[GE, S]) AsSchnorrKey() *schnorrlike.PrivateKey[GE, S] {
	return &sk.PrivateKey
}

// Equal returns true if both keys have the same scalar, public key, seed and nonce key.
func (sk *PrivateKey[GE, S]) Equal(other *PrivateKey[GE, S]) bool {
	if sk == nil || other == nil {
		return sk == other
	}
	return sk.PrivateKey.Equal(&other.PrivateKey) &&
		len(sk.seed) == len(other.seed) && ct.SliceEqual(sk.seed, other.seed) == ct.True &&
		len(sk.nonceKey) == len(other.nonceKey) && ct.SliceEqual(sk.nonceKey, other.nonceKey) == ct.True
}

// Clone returns a deep copy of the key.
func (sk *PrivateKey[GE, S]) Clone() *PrivateKey[GE, S] {
	if sk == nil {
		return nil
	}
	return &PrivateKey[GE, S]{
		PrivateKey: *sk.PrivateKey.Clone(),
		seed:       slices.Clone(sk.seed),
		nonceKey:   slices.Clone(sk.nonceKey),
	}
}

// privateKeyDTO is the CBOR form of a key: the seed alone for a seeded key,
// since it determines everything else, or the scalar and public point for a
// scalar key.
type privateKeyDTO[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]] struct {
	Seed []byte `cbor:"seed,omitempty"`
	SK   S      `cbor:"privateKey,omitempty"`
	PK   GE     `cbor:"publicKey,omitempty"`
}

// MarshalCBOR serialises the key. The output contains secret key material.
func (sk PrivateKey[GE, S]) MarshalCBOR() ([]byte, error) {
	var dto privateKeyDTO[GE, S]
	if sk.seed != nil {
		dto = privateKeyDTO[GE, S]{Seed: sk.seed, SK: *new(S), PK: *new(GE)}
	} else {
		dto = privateKeyDTO[GE, S]{Seed: nil, SK: sk.Value(), PK: sk.PublicKey().Value()}
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to serialise EdDSA private key")
	}
	return data, nil
}

// UnmarshalCBOR deserialises a key, re-expanding it from the seed when one is present.
func (sk *PrivateKey[GE, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*privateKeyDTO[GE, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to deserialise EdDSA private key")
	}
	if dto == nil {
		return signatures.ErrInvalidArgument.WithMessage("private key is nil")
	}
	if dto.Seed != nil {
		if !utils.IsNil(dto.SK) || !utils.IsNil(dto.PK) {
			return signatures.ErrInvalidArgument.WithMessage("seed and scalar are mutually exclusive")
		}
		params, err := curveParamsFor[GE, S]()
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot expand seed")
		}
		expanded, err := params.expandSeed(dto.Seed)
		if err != nil {
			return errs.Wrap(err).WithMessage("cannot expand seed")
		}
		*sk = *expanded
		return nil
	}
	publicKey, err := schnorrlike.NewPublicKey(dto.PK)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to validate private key's public point")
	}
	base, err := schnorrlike.NewPrivateKey(dto.SK, publicKey)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to validate private scalar")
	}
	decoded, err := NewPrivateKeyFromSchnorrKey(base)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to validate private key")
	}
	*sk = *decoded
	return nil
}

func _[GE algebra.PrimeGroupElement[GE, S], S algebra.PrimeFieldElement[S]]() {
	var (
		_ signatures.PrivateKey[*PrivateKey[GE, S]]                             = (*PrivateKey[GE, S])(nil)
		_ signatures.ECPrivateKey[*PrivateKey[GE, S], *PublicKey[GE, S], GE, S] = (*PrivateKey[GE, S])(nil)
	)
}
