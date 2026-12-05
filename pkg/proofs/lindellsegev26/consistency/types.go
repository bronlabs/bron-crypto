package consistency

import (
	"encoding/binary"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/sliceutils"
	"github.com/bronlabs/bron-crypto/pkg/commitments/pedersencom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
)

// Statement is the common input (N, c, P_0, …, P_{m−1}): a Paillier public
// key, a ciphertext under it and the Pedersen digit commitments. The key
// owner must have proven gcd(N, φ(N)) = 1 separately (for example with
// pailliern); the verifier checks the size and small-factor conditions on N
// itself.
type Statement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	publicKey  *paillier.PublicKey
	ciphertext *paillier.Ciphertext
	digits     []*pedersencom.Commitment[E, S]
}

type statementDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	PublicKey  *paillier.PublicKey             `cbor:"publicKey"`
	Ciphertext *paillier.Ciphertext            `cbor:"ciphertext"`
	Digits     []*pedersencom.Commitment[E, S] `cbor:"digits"`
}

// NewStatement constructs a statement. The ciphertext must be a unit modulo
// N² and every digit commitment a non-nil element of the prime-order group.
func NewStatement[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](publicKey *paillier.PublicKey, ciphertext *paillier.Ciphertext, digits []*pedersencom.Commitment[E, S]) (*Statement[E, S], error) {
	if publicKey == nil || ciphertext == nil || ciphertext.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("public key and ciphertext must not be nil")
	}
	if !publicKey.CiphertextGroup().Contains(ciphertext.Value()) {
		return nil, ErrInvalidArgument.WithMessage("ciphertext is not a unit modulo N²")
	}
	if len(digits) == 0 {
		return nil, ErrInvalidArgument.WithMessage("statement must carry at least one digit commitment")
	}
	for j, digit := range digits {
		if digit == nil || utils.IsNil(digit.Value()) || !digit.Value().IsTorsionFree() {
			return nil, ErrInvalidArgument.WithMessage("digit commitment %d is invalid", j)
		}
	}
	return &Statement[E, S]{
		publicKey:  publicKey,
		ciphertext: ciphertext,
		digits:     slices.Clone(digits),
	}, nil
}

// PublicKey returns the Paillier public key.
func (s *Statement[E, S]) PublicKey() *paillier.PublicKey {
	return s.publicKey
}

// Ciphertext returns the ciphertext c.
func (s *Statement[E, S]) Ciphertext() *paillier.Ciphertext {
	return s.ciphertext
}

// Digits returns a copy of the digit commitments P_j.
func (s *Statement[E, S]) Digits() []*pedersencom.Commitment[E, S] {
	return slices.Clone(s.digits)
}

// Bytes serialises the statement for transcript binding.
func (s *Statement[E, S]) Bytes() []byte {
	out := sliceutils.AppendLengthPrefixed([]byte{}, s.publicKey.Group().N().BytesBE())
	out = sliceutils.AppendLengthPrefixed(out, s.ciphertext.Bytes())
	out = binary.BigEndian.AppendUint64(out, uint64(len(s.digits)))
	for _, digit := range s.digits {
		out = sliceutils.AppendLengthPrefixed(out, digit.Value().Bytes())
	}
	return out
}

// MarshalCBOR serialises the statement to CBOR format.
func (s *Statement[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &statementDTO[E, S]{
		PublicKey:  s.publicKey,
		Ciphertext: s.ciphertext,
		Digits:     s.digits,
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
	ss, err := NewStatement(dto.PublicKey, dto.Ciphertext, dto.Digits)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid statement data")
	}
	*s = *ss
	return nil
}

// Witness is the prover's secret opening (x, ω, ρ_0, …, ρ_{m−1}) with
// c = Enc_N(x; ω) and P_j = g^{x_j} h^{ρ_j} for the base-2^τ digits x_j of x.
// It is secret material.
type Witness[S algebra.PrimeFieldElement[S]] struct {
	value     *num.Nat
	nonce     *paillier.Nonce
	blindings []S
}

// NewWitness constructs a witness; its relation to a statement is checked by
// Protocol.ValidateStatement.
func NewWitness[S algebra.PrimeFieldElement[S]](value *num.Nat, nonce *paillier.Nonce, blindings []S) (*Witness[S], error) {
	if value == nil || nonce == nil || nonce.Value() == nil {
		return nil, ErrInvalidArgument.WithMessage("value and nonce must not be nil")
	}
	if len(blindings) == 0 {
		return nil, ErrInvalidArgument.WithMessage("witness must carry at least one blinding")
	}
	for j, blinding := range blindings {
		if utils.IsNil(blinding) {
			return nil, ErrInvalidArgument.WithMessage("blinding %d must not be nil", j)
		}
	}
	return &Witness[S]{
		value:     value,
		nonce:     nonce,
		blindings: slices.Clone(blindings),
	}, nil
}

// Commitment is the prover's first message: for every repetition i the
// Paillier encryption c_i of the combined masks and the mask commitments
// P̄_{i,j}.
type Commitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	ciphertexts []*paillier.Ciphertext
	masks       [][]*pedersencom.Commitment[E, S]
}

type commitmentDTO[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] struct {
	Ciphertexts []*paillier.Ciphertext            `cbor:"ciphertexts"`
	Masks       [][]*pedersencom.Commitment[E, S] `cbor:"masks"`
}

// NewCommitment constructs and validates the shape of a commitment: t
// ciphertexts and t rows of m mask commitments.
func NewCommitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](ciphertexts []*paillier.Ciphertext, masks [][]*pedersencom.Commitment[E, S]) (*Commitment[E, S], error) {
	if len(ciphertexts) != Repetitions || len(masks) != Repetitions {
		return nil, ErrInvalidArgument.WithMessage("commitment must carry %d repetitions", Repetitions)
	}
	m := len(masks[0])
	if m == 0 {
		return nil, ErrInvalidArgument.WithMessage("commitment must carry at least one digit")
	}
	rows := make([][]*pedersencom.Commitment[E, S], Repetitions)
	for i := range Repetitions {
		if ciphertexts[i] == nil || ciphertexts[i].Value() == nil {
			return nil, ErrInvalidArgument.WithMessage("ciphertext %d must not be nil", i)
		}
		if len(masks[i]) != m {
			return nil, ErrInvalidArgument.WithMessage("mask row %d must carry %d commitments", i, m)
		}
		for j, mask := range masks[i] {
			if mask == nil || utils.IsNil(mask.Value()) || !mask.Value().IsTorsionFree() {
				return nil, ErrInvalidArgument.WithMessage("mask commitment (%d, %d) is invalid", i, j)
			}
		}
		rows[i] = slices.Clone(masks[i])
	}
	return &Commitment[E, S]{
		ciphertexts: slices.Clone(ciphertexts),
		masks:       rows,
	}, nil
}

// Ciphertexts returns a copy of the mask encryptions c_i.
func (c *Commitment[E, S]) Ciphertexts() []*paillier.Ciphertext {
	return slices.Clone(c.ciphertexts)
}

// Masks returns a copy of the mask commitments P̄_{i,j}, one row per repetition.
func (c *Commitment[E, S]) Masks() [][]*pedersencom.Commitment[E, S] {
	return cloneRows(c.masks)
}

// Bytes serialises the commitment for transcript binding.
func (c *Commitment[E, S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(len(c.masks[0])))
	for i := range Repetitions {
		out = sliceutils.AppendLengthPrefixed(out, c.ciphertexts[i].Bytes())
		for _, mask := range c.masks[i] {
			out = sliceutils.AppendLengthPrefixed(out, mask.Value().Bytes())
		}
	}
	return out
}

// MarshalCBOR serialises the commitment to CBOR format.
func (c *Commitment[E, S]) MarshalCBOR() ([]byte, error) {
	dto := &commitmentDTO[E, S]{
		Ciphertexts: c.ciphertexts,
		Masks:       c.masks,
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
	cc, err := NewCommitment(dto.Ciphertexts, dto.Masks)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid commitment data")
	}
	*c = *cc
	return nil
}

// State is the prover's secret state between the two moves: the integer
// masks r_{i,j}, their blindings μ_{i,j} and the Paillier nonces ω_i. It is
// secret material.
type State[S algebra.PrimeFieldElement[S]] struct {
	masks      [][]*num.Nat
	maskBlinds [][]S
	nonces     []*paillier.Nonce
}

// NewState constructs and validates the shape of a prover state: t rows of
// m masks and blindings, and t nonces.
func NewState[S algebra.PrimeFieldElement[S]](masks [][]*num.Nat, maskBlinds [][]S, nonces []*paillier.Nonce) (*State[S], error) {
	if err := validateRepetitions("state", masks, maskBlinds, nonces); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid state shape")
	}
	return &State[S]{
		masks:      cloneRows(masks),
		maskBlinds: cloneRows(maskBlinds),
		nonces:     slices.Clone(nonces),
	}, nil
}

// Response is the prover's second message: the integers d_{i,j}, the scalars
// η_{i,j} and the Paillier nonces D_i.
type Response[S algebra.PrimeFieldElement[S]] struct {
	integers [][]*num.Nat
	scalars  [][]S
	nonces   []*paillier.Nonce
}

type responseDTO[S algebra.PrimeFieldElement[S]] struct {
	Integers [][]*num.Nat      `cbor:"integers"`
	Scalars  [][]S             `cbor:"scalars"`
	Nonces   []*paillier.Nonce `cbor:"nonces"`
}

// NewResponse constructs and validates the shape of a response: t rows of m
// integers and scalars, and t nonces.
func NewResponse[S algebra.PrimeFieldElement[S]](integers [][]*num.Nat, scalars [][]S, nonces []*paillier.Nonce) (*Response[S], error) {
	if err := validateRepetitions("response", integers, scalars, nonces); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid response shape")
	}
	return &Response[S]{
		integers: cloneRows(integers),
		scalars:  cloneRows(scalars),
		nonces:   slices.Clone(nonces),
	}, nil
}

// Integers returns a copy of the response integers d_{i,j}, one row per repetition.
func (r *Response[S]) Integers() [][]*num.Nat {
	return cloneRows(r.integers)
}

// Scalars returns a copy of the response scalars η_{i,j}, one row per repetition.
func (r *Response[S]) Scalars() [][]S {
	return cloneRows(r.scalars)
}

// Nonces returns a copy of the response nonces D_i.
func (r *Response[S]) Nonces() []*paillier.Nonce {
	return slices.Clone(r.nonces)
}

// Bytes serialises the response for transcript binding.
func (r *Response[S]) Bytes() []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(len(r.integers[0])))
	for i := range Repetitions {
		for j := range r.integers[i] {
			out = sliceutils.AppendLengthPrefixed(out, r.integers[i][j].BytesBE())
			out = sliceutils.AppendLengthPrefixed(out, r.scalars[i][j].Bytes())
		}
		out = sliceutils.AppendLengthPrefixed(out, r.nonces[i].Bytes())
	}
	return out
}

// MarshalCBOR serialises the response to CBOR format.
func (r *Response[S]) MarshalCBOR() ([]byte, error) {
	dto := &responseDTO[S]{
		Integers: r.integers,
		Scalars:  r.scalars,
		Nonces:   r.nonces,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("could not marshal response to CBOR")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the response.
func (r *Response[S]) UnmarshalCBOR(data []byte) error {
	dto, err := serde.UnmarshalCBOR[*responseDTO[S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("could not unmarshal response from CBOR")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("response DTO must not be nil")
	}
	rr, err := NewResponse(dto.Integers, dto.Scalars, dto.Nonces)
	if err != nil {
		return errs.Wrap(err).WithMessage("invalid response data")
	}
	*r = *rr
	return nil
}

// validateRepetitions checks the t × m shape shared by the prover state and
// the response: t rows of m non-nil integers and scalars, and t non-nil
// nonces.
func validateRepetitions[S algebra.PrimeFieldElement[S]](what string, integers [][]*num.Nat, scalars [][]S, nonces []*paillier.Nonce) error {
	if len(integers) != Repetitions || len(scalars) != Repetitions || len(nonces) != Repetitions {
		return ErrInvalidArgument.WithMessage("%s must carry %d repetitions", what, Repetitions)
	}
	m := len(integers[0])
	if m == 0 {
		return ErrInvalidArgument.WithMessage("%s must carry at least one digit", what)
	}
	for i := range Repetitions {
		if len(integers[i]) != m || len(scalars[i]) != m {
			return ErrInvalidArgument.WithMessage("%s row %d must carry %d digits", what, i, m)
		}
		for j := range m {
			if integers[i][j] == nil || utils.IsNil(scalars[i][j]) {
				return ErrInvalidArgument.WithMessage("%s entry (%d, %d) must not be nil", what, i, j)
			}
		}
		if nonces[i] == nil || nonces[i].Value() == nil {
			return ErrInvalidArgument.WithMessage("%s nonce %d must not be nil", what, i)
		}
	}
	return nil
}

// cloneRows deep-copies a table of rows.
func cloneRows[T any](rows [][]T) [][]T {
	out := make([][]T, len(rows))
	for i := range rows {
		out[i] = slices.Clone(rows[i])
	}
	return out
}
