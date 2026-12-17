package pdl

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/proofs/lindellsegev26/paillierrange"
)

// Statement is the common input (N, c_key, Q1): a Paillier public key, a
// ciphertext under it and a curve point. The key owner must have proven
// gcd(N, φ(N)) = 1 separately (for example with pailliern); the verifier
// checks the size and small-factor conditions on N itself.
type Statement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	publicKey  *paillier.PublicKey
	ciphertext *paillier.Ciphertext
	point      E
}

type statementDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	PublicKey  *paillier.PublicKey  `cbor:"publicKey"`
	Ciphertext *paillier.Ciphertext `cbor:"ciphertext"`
	Point      E                    `cbor:"point"`
}

// NewStatement constructs a statement. The ciphertext must be a unit modulo
// N² and the point a non-nil element of the prime-order group.
func NewStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](publicKey *paillier.PublicKey, ciphertext *paillier.Ciphertext, point E) (*Statement[E, S], error) {
	if publicKey == nil || ciphertext == nil || ciphertext.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("public key and ciphertext must not be nil")
	}
	if !publicKey.CiphertextGroup().Contains(ciphertext.Value()) {
		return nil, ErrInvalidArgument.WithMessage("ciphertext is not a unit modulo N²")
	}
	if utils.IsNil(point) || !point.IsTorsionFree() {
		return nil, ErrInvalidArgument.WithMessage("point must be a non-nil element of the prime-order group")
	}
	return &Statement[E, S]{
		publicKey:  publicKey,
		ciphertext: ciphertext,
		point:      point,
	}, nil
}

// PublicKey returns the Paillier public key.
func (s *Statement[E, S]) PublicKey() *paillier.PublicKey {
	return s.publicKey
}

// Ciphertext returns the ciphertext c_key.
func (s *Statement[E, S]) Ciphertext() *paillier.Ciphertext {
	return s.ciphertext
}

// Point returns Q1.
func (s *Statement[E, S]) Point() E {
	return s.point
}

// Bytes serialises the statement for transcript binding.
func (s *Statement[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, s.publicKey.Group().N().BytesBE())
	out = sliceutils.AppendLengthPrefixed(out, s.ciphertext.Bytes())
	return sliceutils.AppendLengthPrefixed(out, s.point.Bytes())
}

// MarshalCBOR serialises the statement to CBOR format.
func (s *Statement[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &statementDTO[E, S]{
		PublicKey:  s.publicKey,
		Ciphertext: s.ciphertext,
		Point:      s.point,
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
	ss, err := NewStatement(dto.PublicKey, dto.Ciphertext, dto.Point)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid statement data")
	}
	*s = *ss
	return nil
}

// Witness is the prover's secret opening (x1, r_key) with
// c_key = Enc_N(x1; r_key) and Q1 = x1·G. It is secret material.
type Witness struct {
	value *num.Nat
	nonce *paillier.Nonce
}

// NewWitness constructs a witness; its relation to a statement is checked by
// NewProver.
func NewWitness(value *num.Nat, nonce *paillier.Nonce) (*Witness, error) {
	if value == nil || nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("value and nonce must not be nil")
	}
	return &Witness{value: value, nonce: nonce}, nil
}

// Round1Message is the prover's first message (c_r, R): a Paillier
// encryption of the mask and the mask times the generator.
type Round1Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	ciphertext *paillier.Ciphertext
	point      E
}

type round1MessageDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Ciphertext *paillier.Ciphertext `cbor:"ciphertext"`
	Point      E                    `cbor:"point"`
}

// NewRound1Message constructs and validates a first message.
func NewRound1Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](ciphertext *paillier.Ciphertext, point E) (*Round1Message[E, S], error) {
	if ciphertext == nil || ciphertext.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("ciphertext must not be nil")
	}
	if utils.IsNil(point) || !point.IsTorsionFree() {
		return nil, ErrInvalidArgument.WithMessage("point must be a non-nil element of the prime-order group")
	}
	return &Round1Message[E, S]{ciphertext: ciphertext, point: point}, nil
}

// Ciphertext returns c_r.
func (m *Round1Message[E, S]) Ciphertext() *paillier.Ciphertext {
	return m.ciphertext
}

// Point returns R.
func (m *Round1Message[E, S]) Point() E {
	return m.point
}

// Bytes serialises the message for transcript binding.
func (m *Round1Message[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, m.ciphertext.Bytes())
	return sliceutils.AppendLengthPrefixed(out, m.point.Bytes())
}

// MarshalCBOR serialises the message to CBOR format.
func (m *Round1Message[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &round1MessageDTO[E, S]{Ciphertext: m.ciphertext, Point: m.point}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal round 1 message to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *Round1Message[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*round1MessageDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal round 1 message from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("round 1 message DTO must not be nil")
	}
	mm, err := NewRound1Message(dto.Ciphertext, dto.Point)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid round 1 message data")
	}
	*m = *mm
	return nil
}

// Response is the prover's answer (z, r_z) to the challenge e: the integer
// response z = e·x1 + r and the combined Paillier nonce.
type Response struct {
	integer *num.Nat
	nonce   *paillier.Nonce
}

type responseDTO struct {
	Integer *num.Nat        `cbor:"integer"`
	Nonce   *paillier.Nonce `cbor:"nonce"`
}

// NewResponse constructs and validates a response.
func NewResponse(integer *num.Nat, nonce *paillier.Nonce) (*Response, error) {
	if integer == nil || nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("integer and nonce must not be nil")
	}
	return &Response{integer: integer, nonce: nonce}, nil
}

// Integer returns z.
func (r *Response) Integer() *num.Nat {
	return r.integer
}

// Nonce returns r_z.
func (r *Response) Nonce() *paillier.Nonce {
	return r.nonce
}

// Bytes serialises the response for transcript binding.
func (r *Response) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, r.integer.BytesBE())
	return sliceutils.AppendLengthPrefixed(out, r.nonce.Bytes())
}

// MarshalCBOR serialises the response to CBOR format.
func (r *Response) MarshalCBOR() ([]byte, error) {
	dto := &responseDTO{Integer: r.integer, Nonce: r.nonce}
	data, err := serde.MarshalCBOR(dto)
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
	rr, err := NewResponse(dto.Integer, dto.Nonce)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid response data")
	}
	*r = *rr
	return nil
}

// Round2Message is the prover's second message: the response (z, r_z)
// together with the first message of the Paillier range argument.
type Round2Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	response *Response
	rng      *paillierrange.Round1Message[E, S]
}

type round2MessageDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Response *Response                          `cbor:"response"`
	Range    *paillierrange.Round1Message[E, S] `cbor:"range"`
}

// NewRound2Message wraps the two messages.
func NewRound2Message[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](response *Response, rng *paillierrange.Round1Message[E, S]) (*Round2Message[E, S], error) {
	if response == nil || rng == nil {
		return nil, ErrInvalidArgument.WithMessage("both parts must not be nil")
	}
	return &Round2Message[E, S]{response: response, rng: rng}, nil
}

// Response returns (z, r_z).
func (m *Round2Message[E, S]) Response() *Response {
	return m.response
}

// Range returns the range argument's first message.
func (m *Round2Message[E, S]) Range() *paillierrange.Round1Message[E, S] {
	return m.rng
}

// MarshalCBOR serialises the message to CBOR format.
func (m *Round2Message[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &round2MessageDTO[E, S]{Response: m.response, Range: m.rng}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal round 2 message to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the message.
func (m *Round2Message[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*round2MessageDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal round 2 message from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("round 2 message DTO must not be nil")
	}
	mm, err := NewRound2Message(dto.Response, dto.Range)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid round 2 message data")
	}
	*m = *mm
	return nil
}

// Proof is the non-interactive argument: the first message (c_r, R), the
// response (z, r_z) and the Paillier range proof on (N, c_key).
type Proof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	first      *Round1Message[E, S]
	response   *Response
	rangeProof *paillierrange.Proof[E, S]
}

type proofDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	First      *Round1Message[E, S]       `cbor:"first"`
	Response   *Response                  `cbor:"response"`
	RangeProof *paillierrange.Proof[E, S] `cbor:"rangeProof"`
}

// NewProof assembles and validates a non-interactive proof.
func NewProof[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](first *Round1Message[E, S], response *Response, rangeProof *paillierrange.Proof[E, S]) (*Proof[E, S], error) {
	if first == nil || response == nil || rangeProof == nil {
		return nil, ErrInvalidArgument.WithMessage("first message, response and range proof must not be nil")
	}
	return &Proof[E, S]{
		first:      first,
		response:   response,
		rangeProof: rangeProof,
	}, nil
}

// First returns (c_r, R).
func (p *Proof[E, S]) First() *Round1Message[E, S] {
	return p.first
}

// Response returns (z, r_z).
func (p *Proof[E, S]) Response() *Response {
	return p.response
}

// RangeProof returns the Paillier range proof.
func (p *Proof[E, S]) RangeProof() *paillierrange.Proof[E, S] {
	return p.rangeProof
}

// Bytes serialises the proof.
func (p *Proof[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, p.first.Bytes())
	out = sliceutils.AppendLengthPrefixed(out, p.response.Bytes())
	return sliceutils.AppendLengthPrefixed(out, p.rangeProof.Bytes())
}

// MarshalCBOR serialises the proof to CBOR format.
func (p *Proof[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &proofDTO[E, S]{
		First:      p.first,
		Response:   p.response,
		RangeProof: p.rangeProof,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal proof to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the proof.
func (p *Proof[E, S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*proofDTO[E, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal proof from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("proof DTO must not be nil")
	}
	pp, err := NewProof(dto.First, dto.Response, dto.RangeProof)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid proof data")
	}
	*p = *pp
	return nil
}
