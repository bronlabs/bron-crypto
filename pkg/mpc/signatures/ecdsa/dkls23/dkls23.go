package dkls23

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	sigecdsa "github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

// Shard holds a tECDSA key share.
type Shard[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	mpc.BaseShard[P, S]
}

// PublicKey returns the public key.
func (sh *Shard[P, B, S]) PublicKey() *sigecdsa.PublicKey[P, B, S] {
	pkValue := sh.PublicKeyValue()
	pk, err := sigecdsa.NewPublicKey(pkValue)
	if err != nil {
		panic(err) // this should never happen.
	}
	return pk
}

func (sh *Shard[P, B, S]) Equal(rhs *Shard[P, B, S]) bool {
	return sh.BaseShard.Equal(&rhs.BaseShard)
}

// NewShard returns a new shard.
func NewShard[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](baseShard *mpc.BaseShard[P, S]) (*Shard[P, B, S], error) {
	if baseShard == nil {
		return nil, ErrNil.WithMessage("base shard")
	}

	return &Shard[P, B, S]{BaseShard: *baseShard}, nil
}

type PartialSignature[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	r P
	u S
	w S
}

// MarshalCBOR encodes the partial signature in CBOR.
func (ps *PartialSignature[P, B, S]) MarshalCBOR() ([]byte, error) {
	dto := &partialSignatureDTO[P, B, S]{
		R: ps.r,
		U: ps.u,
		W: ps.w,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal dkls23 PartialSignature")
	}
	return data, nil
}

// UnmarshalCBOR decodes the partial signature from CBOR.
func (ps *PartialSignature[P, B, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*partialSignatureDTO[P, B, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal dkls23 PartialSignature")
	}
	ps2, err := NewPartialSignature(dto.R, dto.U, dto.W)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to create dkls23 PartialSignature")
	}

	*ps = *ps2
	return nil
}

type partialSignatureDTO[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	R P `cbor:"r"`
	U S `cbor:"u"`
	W S `cbor:"w"`
}

// R returns the aggregated nonce point the partial signature carries.
func (ps *PartialSignature[P, B, S]) R() P {
	return ps.r
}

// U returns the share u_i of the partial signature.
func (ps *PartialSignature[P, B, S]) U() S {
	return ps.u
}

// W returns the share w_i of the partial signature.
func (ps *PartialSignature[P, B, S]) W() S {
	return ps.w
}

// NewPartialSignature returns a new partial signature.
func NewPartialSignature[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](r P, u, w S) (*PartialSignature[P, B, S], error) {
	if utils.IsNil(r) || utils.IsNil(u) || utils.IsNil(w) || r.IsOpIdentity() || w.IsZero() || u.IsZero() {
		return nil, ErrFailed.WithMessage("invalid arguments")
	}

	ps := &PartialSignature[P, B, S]{
		r,
		u,
		w,
	}
	return ps, nil
}

// Aggregate computes the sum of partial signatures to get a valid signature. It also normalises the signature to the low-s form as well as attaches the recovery id to the final signature.
//
// It is the stateless aggregation of NewAggregator for partial signatures
// without sender identifiers: the partial signatures must agree with each
// other on the nonce point R (Segev26, Step 4a) and the signature must
// reconstruct that R (Step 4c); neither failure can be attributed. A party
// that took part in the session should use NewCosigningAggregator, which
// checks against its own R and attributes a mismatch to its sender.
func Aggregate[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](suite *sigecdsa.Suite[P, B, S], publicKey *sigecdsa.PublicKey[P, B, S], message []byte, partialSignatures ...*PartialSignature[P, B, S]) (*sigecdsa.Signature[S], error) {
	if suite == nil || publicKey == nil {
		return nil, ErrNil.WithMessage("suite or public key")
	}
	if len(partialSignatures) == 0 {
		return nil, ErrFailed.WithMessage("no partial signatures provided")
	}
	field := suite.ScalarField()
	u, w := field.Zero(), field.Zero()

	var r P
	for i, partialSignature := range partialSignatures {
		if partialSignature == nil {
			return nil, ErrNil.WithMessage("partial signature at index %d", i)
		}
		if i == 0 {
			r = partialSignature.r
		}
		// Nonce-consistency check (Segev26, Step 4a).
		if !partialSignature.r.Equal(r) {
			return nil, base.ErrAbort.WithMessage("partial signature mismatch between indices 0 and %d", i)
		}
		u = u.Add(partialSignature.u)
		w = w.Add(partialSignature.w)
	}
	return finishAggregation(suite, publicKey, message, r, u, w)
}
