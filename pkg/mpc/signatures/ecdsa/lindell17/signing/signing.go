package signing

import (
	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/hashing"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

// paillierPlaintextToScalar performs centred signed decoding of a decrypted
// partial signature and reduces the result into the scalar field: a
// plaintext in [N/2, N) is read as the negative integer it stands for.
func paillierPlaintextToScalar[S algebra.PrimeFieldElement[S]](plaintext *paillier.Plaintext, scalarField algebra.PrimeField[S]) (S, error) {
	if plaintext == nil || scalarField == nil {
		return *new(S), ErrInvalidArgument.WithMessage("plaintext and scalar field must not be nil")
	}
	integer := plaintext.Normalise()
	scalar, err := scalarField.FromBytesBEReduce(integer.Abs().BytesBE())
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot reduce Paillier plaintext to scalar")
	}
	if integer.IsNegative() {
		return scalar.Neg(), nil
	}
	return scalar, nil
}

// MessageToScalar hashes a message into a curve scalar. It returns
// ErrInvalidArgument if cipherSuite is nil.
func MessageToScalar[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](cipherSuite *ecdsa.Suite[P, B, S], message []byte) (S, error) {
	if cipherSuite == nil {
		return *new(S), ErrInvalidArgument.WithMessage("suite must not be nil")
	}
	messageHash, err := hashing.Hash(cipherSuite.HashFunc(), message)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot hash message")
	}
	sc, err := ecdsa.DigestToScalar(cipherSuite.ScalarField(), messageHash)
	if err != nil {
		return *new(S), errs.Wrap(err).WithMessage("cannot convert digest to scalar")
	}
	return sc, nil
}
