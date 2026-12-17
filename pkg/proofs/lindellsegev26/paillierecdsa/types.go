package paillierecdsa

import (
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
)

// validateTriple checks that a slice holds exactly witnessCount non-nil
// entries, one per committed witness.
func validateTriple[T any](what string, items []T) error {
	if len(items) != witnessCount {
		return ErrInvalidArgument.WithMessage("expected %d %s, got %d", witnessCount, what, len(items))
	}
	for _, item := range items {
		if utils.IsNil(item) {
			return ErrInvalidArgument.WithMessage("%s must not be nil", what)
		}
	}
	return nil
}

// Statement is the common input (N, c'_key, c, Q2, m', r, R2): P1's Paillier
// key, the scaled key ciphertext c'_key that both parties compute from P1's
// encrypted key share (r ⊙ c_key in the paper), P2's partial-signature
// ciphertext, P2's public share, the message digest, the signature value r
// and P2's nonce point.
type Statement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	publicKey           *paillier.PublicKey
	scaledKeyCiphertext *paillier.Ciphertext
	ciphertext          *paillier.Ciphertext
	sharePoint          E
	message             S
	r                   S
	noncePoint          E
}

type statementDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	PublicKey           *paillier.PublicKey  `cbor:"publicKey"`
	ScaledKeyCiphertext *paillier.Ciphertext `cbor:"scaledKeyCiphertext"`
	Ciphertext          *paillier.Ciphertext `cbor:"ciphertext"`
	SharePoint          E                    `cbor:"sharePoint"`
	Message             S                    `cbor:"message"`
	R                   S                    `cbor:"r"`
	NoncePoint          E                    `cbor:"noncePoint"`
}

// NewStatement constructs a statement. Both ciphertexts must be units
// modulo N², the points elements of the prime-order group, and the nonce
// point R2 must not be the identity.
func NewStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](publicKey *paillier.PublicKey, scaledKeyCiphertext, ciphertext *paillier.Ciphertext, sharePoint E, message, r S, noncePoint E) (*Statement[E, S], error) {
	if publicKey == nil || scaledKeyCiphertext == nil || scaledKeyCiphertext.Value() == nil || ciphertext == nil || ciphertext.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("public key and ciphertexts must not be nil")
	}
	if !publicKey.CiphertextGroup().Contains(scaledKeyCiphertext.Value()) || !publicKey.CiphertextGroup().Contains(ciphertext.Value()) {
		return nil, ErrInvalidArgument.WithMessage("ciphertexts must be units modulo N²")
	}
	if utils.IsNil(sharePoint) || !sharePoint.IsTorsionFree() {
		return nil, ErrInvalidArgument.WithMessage("share point must be a non-nil element of the prime-order group")
	}
	if utils.IsNil(noncePoint) || !noncePoint.IsTorsionFree() || noncePoint.IsOpIdentity() {
		return nil, ErrInvalidArgument.WithMessage("nonce point must be a non-identity element of the prime-order group")
	}
	if utils.IsNil(message) || utils.IsNil(r) {
		return nil, ErrInvalidArgument.WithMessage("message and r must not be nil")
	}
	return &Statement[E, S]{
		publicKey:           publicKey,
		scaledKeyCiphertext: scaledKeyCiphertext,
		ciphertext:          ciphertext,
		sharePoint:          sharePoint,
		message:             message,
		r:                   r,
		noncePoint:          noncePoint,
	}, nil
}

// PublicKey returns N.
func (s *Statement[E, S]) PublicKey() *paillier.PublicKey { return s.publicKey }

// ScaledKeyCiphertext returns c'_key.
func (s *Statement[E, S]) ScaledKeyCiphertext() *paillier.Ciphertext { return s.scaledKeyCiphertext }

// Ciphertext returns c.
func (s *Statement[E, S]) Ciphertext() *paillier.Ciphertext { return s.ciphertext }

// SharePoint returns Q2.
func (s *Statement[E, S]) SharePoint() E { return s.sharePoint }

// Message returns m'.
func (s *Statement[E, S]) Message() S { return s.message }

// R returns r.
func (s *Statement[E, S]) R() S { return s.r }

// NoncePoint returns R2.
func (s *Statement[E, S]) NoncePoint() E { return s.noncePoint }

// Bytes serialises the statement for transcript binding.
func (s *Statement[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, s.publicKey.Group().N().BytesBE())
	out = sliceutils.AppendLengthPrefixed(out, s.scaledKeyCiphertext.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, s.ciphertext.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, s.sharePoint.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, s.message.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, s.r.Bytes())
	return sliceutils.AppendLengthPrefixed(out, s.noncePoint.Bytes())
}

// MarshalCBOR serialises the statement to CBOR format.
func (s *Statement[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &statementDTO[E, S]{
		PublicKey:           s.publicKey,
		ScaledKeyCiphertext: s.scaledKeyCiphertext,
		Ciphertext:          s.ciphertext,
		SharePoint:          s.sharePoint,
		Message:             s.message,
		R:                   s.r,
		NoncePoint:          s.noncePoint,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal statement to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the statement.
func (s *Statement[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*statementDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal statement from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("statement DTO must not be nil")
	}
	ss, err := NewStatement(dto.PublicKey, dto.ScaledKeyCiphertext, dto.Ciphertext, dto.SharePoint, dto.Message, dto.R, dto.NoncePoint)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid statement data")
	}
	*s = *ss
	return nil
}

// Witness is P2's secret (w1, w2, w3, w4): the inverse nonce share
// k2⁻¹ mod q, the product k2⁻¹·x2 mod q, the masking value
// ρ ∈ [0, Protocol.MaskBound) and the Paillier nonce of c. It is secret
// material.
type Witness[S algebra.PrimeFieldElement[S]] struct {
	inverseNonce S
	shareTerm    S
	mask         *num.Nat
	nonce        *paillier.Nonce
}

// NewWitness constructs a witness; its relation to a statement is checked by
// Protocol.ValidateStatement.
func NewWitness[S algebra.PrimeFieldElement[S]](inverseNonce, shareTerm S, mask *num.Nat, nonce *paillier.Nonce) (*Witness[S], error) {
	if utils.IsNil(inverseNonce) || utils.IsNil(shareTerm) || mask == nil || nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("witness parts must not be nil")
	}
	return &Witness[S]{inverseNonce: inverseNonce, shareTerm: shareTerm, mask: mask, nonce: nonce}, nil
}

// InverseNonce returns w1 = k2⁻¹ mod q.
func (w *Witness[S]) InverseNonce() S { return w.inverseNonce }

// ShareTerm returns w2 = k2⁻¹·x2 mod q.
func (w *Witness[S]) ShareTerm() S { return w.shareTerm }

// Mask returns w3 = ρ.
func (w *Witness[S]) Mask() *num.Nat { return w.mask }

// Nonce returns w4, the Paillier nonce of c.
func (w *Witness[S]) Nonce() *paillier.Nonce { return w.nonce }

// Commitment is the prover's first message: the integer commitments W_i to
// the witnesses, the integer commitments W'_i to the masks, the curve points
// G' = w'_1·R2 and Q'_2 = w'_2·R2, and the mask ciphertext c'_enc.
type Commitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	witnessCommitments []*intcom.Commitment
	maskCommitments    []*intcom.Commitment
	generatorMask      E
	shareMask          E
	ciphertextMask     *paillier.Ciphertext
}

type commitmentDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	WitnessCommitments []*intcom.Commitment `cbor:"witnessCommitments"`
	MaskCommitments    []*intcom.Commitment `cbor:"maskCommitments"`
	GeneratorMask      E                    `cbor:"generatorMask"`
	ShareMask          E                    `cbor:"shareMask"`
	CiphertextMask     *paillier.Ciphertext `cbor:"ciphertextMask"`
}

// NewCommitment constructs and validates a first message.
func NewCommitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](witnessCommitments, maskCommitments []*intcom.Commitment, generatorMask, shareMask E, ciphertextMask *paillier.Ciphertext) (*Commitment[E, S], error) {
	if err := validateTriple("witness commitments", witnessCommitments); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid commitment")
	}
	if err := validateTriple("mask commitments", maskCommitments); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid commitment")
	}
	if utils.IsNil(generatorMask) || !generatorMask.IsTorsionFree() || utils.IsNil(shareMask) || !shareMask.IsTorsionFree() {
		return nil, ErrInvalidArgument.WithMessage("mask points must be non-nil elements of the prime-order group")
	}
	if ciphertextMask == nil || ciphertextMask.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("mask ciphertext must not be nil")
	}
	return &Commitment[E, S]{
		witnessCommitments: slices.Clone(witnessCommitments),
		maskCommitments:    slices.Clone(maskCommitments),
		generatorMask:      generatorMask,
		shareMask:          shareMask,
		ciphertextMask:     ciphertextMask,
	}, nil
}

// WitnessCommitments returns W_1, W_2, W_3.
func (c *Commitment[E, S]) WitnessCommitments() []*intcom.Commitment { return c.witnessCommitments }

// MaskCommitments returns W'_1, W'_2, W'_3.
func (c *Commitment[E, S]) MaskCommitments() []*intcom.Commitment { return c.maskCommitments }

// GeneratorMask returns G'.
func (c *Commitment[E, S]) GeneratorMask() E { return c.generatorMask }

// ShareMask returns Q'_2.
func (c *Commitment[E, S]) ShareMask() E { return c.shareMask }

// CiphertextMask returns c'_enc.
func (c *Commitment[E, S]) CiphertextMask() *paillier.Ciphertext { return c.ciphertextMask }

// Bytes serialises the commitment for transcript binding.
func (c *Commitment[E, S]) Bytes() []byte {
	out := []byte{}
	for _, commitment := range c.witnessCommitments {
		out = sliceutils.AppendLengthPrefixed(out, commitment.Value().Bytes())
	}
	for _, commitment := range c.maskCommitments {
		out = sliceutils.AppendLengthPrefixed(out, commitment.Value().Bytes())
	}
	out = sliceutils.AppendLengthPrefixed(out, c.generatorMask.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, c.shareMask.Bytes())
	return sliceutils.AppendLengthPrefixed(out, c.ciphertextMask.Bytes())
}

// MarshalCBOR serialises the commitment to CBOR format.
func (c *Commitment[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &commitmentDTO[E, S]{
		WitnessCommitments: c.witnessCommitments,
		MaskCommitments:    c.maskCommitments,
		GeneratorMask:      c.generatorMask,
		ShareMask:          c.shareMask,
		CiphertextMask:     c.ciphertextMask,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal commitment to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the commitment.
func (c *Commitment[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*commitmentDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal commitment from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("commitment DTO must not be nil")
	}
	cc, err := NewCommitment(dto.WitnessCommitments, dto.MaskCommitments, dto.GeneratorMask, dto.ShareMask, dto.CiphertextMask)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid commitment data")
	}
	*c = *cc
	return nil
}

// State is the prover's secret state between its two moves: the masks w'_i,
// the commitment randomness r_{W_i}, the mask randomness r'_{W_i} and the
// mask ciphertext's Paillier nonce r_enc. It is secret material.
type State struct {
	masks         []*num.Int
	blindings     []*intcom.Witness
	maskBlindings []*intcom.Witness
	nonce         *paillier.Nonce
}

// NewState constructs a prover state.
func NewState(masks []*num.Int, blindings, maskBlindings []*intcom.Witness, nonce *paillier.Nonce) (*State, error) {
	if err := validateTriple("masks", masks); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid state")
	}
	if err := validateTriple("blindings", blindings); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid state")
	}
	if err := validateTriple("mask blindings", maskBlindings); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid state")
	}
	if nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("nonce must not be nil")
	}
	return &State{
		masks:         slices.Clone(masks),
		blindings:     slices.Clone(blindings),
		maskBlindings: slices.Clone(maskBlindings),
		nonce:         nonce,
	}, nil
}

// Response is the prover's last message: the integers w”_i = w'_i + e·w_i,
// the commitment randomness r”_{W_i} = r'_{W_i} + e·r_{W_i} and the nonce
// r”_enc = r_enc·w4^e.
type Response struct {
	values    []*num.Int
	blindings []*intcom.Witness
	nonce     *paillier.Nonce
}

type responseDTO struct {
	Values    []*num.Int        `cbor:"values"`
	Blindings []*intcom.Witness `cbor:"blindings"`
	Nonce     *paillier.Nonce   `cbor:"nonce"`
}

// NewResponse constructs and validates a response.
func NewResponse(values []*num.Int, blindings []*intcom.Witness, nonce *paillier.Nonce) (*Response, error) {
	if err := validateTriple("values", values); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid response")
	}
	if err := validateTriple("blindings", blindings); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid response")
	}
	if nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("nonce must not be nil")
	}
	return &Response{
		values:    slices.Clone(values),
		blindings: slices.Clone(blindings),
		nonce:     nonce,
	}, nil
}

// Values returns w”_1, w”_2, w”_3.
func (r *Response) Values() []*num.Int { return r.values }

// Blindings returns r”_{W_1}, r”_{W_2}, r”_{W_3}.
func (r *Response) Blindings() []*intcom.Witness { return r.blindings }

// Nonce returns r”_enc.
func (r *Response) Nonce() *paillier.Nonce { return r.nonce }

// Bytes serialises the response for transcript binding.
func (r *Response) Bytes() []byte {
	out := []byte{}
	for _, value := range r.values {
		out = sliceutils.AppendLengthPrefixed(out, value.Bytes())
	}
	for _, blinding := range r.blindings {
		out = sliceutils.AppendLengthPrefixed(out, blinding.Value().Bytes())
	}
	return sliceutils.AppendLengthPrefixed(out, r.nonce.Bytes())
}

// MarshalCBOR serialises the response to CBOR format.
func (r *Response) MarshalCBOR() ([]byte, error) {
	data, err := serde.MarshalCBOR(&responseDTO{Values: r.values, Blindings: r.blindings, Nonce: r.nonce})
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal response to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the response.
func (r *Response) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*responseDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal response from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("response DTO must not be nil")
	}
	rr, err := NewResponse(dto.Values, dto.Blindings, dto.Nonce)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid response data")
	}
	*r = *rr
	return nil
}
