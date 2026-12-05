package dkls23_test

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashset"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/hashing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/mpc/signatures/ecdsa/dkls23"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

type k256PartialSignature = dkls23.PartialSignature[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]

// makePartialSignatures splits an honest (u, w) decomposition of an ECDSA
// signature on message into n partial signatures carrying the nonce point R.
func makePartialSignatures(t *testing.T, suite *ecdsa.Suite[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], message []byte, n int) (*ecdsa.PublicKey[*k256.Point, *k256.BaseFieldElement, *k256.Scalar], []*k256PartialSignature) {
	t.Helper()
	prng := pcg.NewRandomised()
	field := suite.ScalarField()

	sk, err := field.Random(prng)
	require.NoError(t, err)
	pk, err := ecdsa.NewPublicKey(suite.Curve().ScalarBaseMul(sk))
	require.NoError(t, err)
	r, err := field.Random(prng)
	require.NoError(t, err)
	bigR := suite.Curve().ScalarBaseMul(r)
	phi, err := field.Random(prng)
	require.NoError(t, err)

	digest, err := hashing.Hash(suite.HashFunc(), message)
	require.NoError(t, err)
	m, err := ecdsa.DigestToScalar(field, digest)
	require.NoError(t, err)
	rxi, err := bigR.AffineX()
	require.NoError(t, err)
	rx, err := field.FromWideBytes(rxi.Bytes())
	require.NoError(t, err)

	// u = r·φ, v = sk·φ, w = m·φ + r_x·v, so that w/u = (m + r_x·sk)/r.
	u := r.Mul(phi)
	w := m.Mul(phi).Add(rx.Mul(sk.Mul(phi)))

	partials := make([]*k256PartialSignature, n)
	uRest, wRest := u, w
	for i := range n {
		ui, wi := uRest, wRest
		if i < n-1 {
			ui, err = field.Random(prng)
			require.NoError(t, err)
			wi, err = field.Random(prng)
			require.NoError(t, err)
			uRest, wRest = uRest.Sub(ui), wRest.Sub(wi)
		}
		partials[i], err = dkls23.NewPartialSignature(bigR, ui, wi)
		require.NoError(t, err)
	}
	return pk, partials
}

func TestAggregate(t *testing.T) {
	t.Parallel()

	suite, err := ecdsa.NewSuite(k256.NewCurve(), sha256.New)
	require.NoError(t, err)
	message := []byte("aggregate me")

	t.Run("honest shares aggregate to a valid signature", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 3)
		signature, err := dkls23.Aggregate(suite, pk, message, partials...)
		require.NoError(t, err)
		verifier, err := ecdsa.NewVerifier(suite)
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(signature, pk, message))
		require.True(t, signature.IsNormalized())
	})

	t.Run("sign-consistency check rejects shares that negate s", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 2)
		// Negating every w yields (r_x, −s): a valid ECDSA signature that
		// reconstructs −R, which Segev26's Step 4c rules out.
		for i, p := range partials {
			negated, err := dkls23.NewPartialSignature(p.R(), p.U(), p.W().Neg())
			require.NoError(t, err)
			partials[i] = negated
		}
		_, err := dkls23.Aggregate(suite, pk, message, partials...)
		require.ErrorIs(t, err, base.ErrAbort)
		require.ErrorContains(t, err, "sign-consistency")
	})

	t.Run("nonce-consistency check rejects a different R", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 2)
		other, err := dkls23.NewPartialSignature(partials[1].R().Add(partials[1].R()), partials[1].U(), partials[1].W())
		require.NoError(t, err)
		partials[1] = other
		_, err = dkls23.Aggregate(suite, pk, message, partials...)
		require.ErrorIs(t, err, base.ErrAbort)
	})

	t.Run("wrong public key is rejected", func(t *testing.T) {
		t.Parallel()
		_, partials := makePartialSignatures(t, suite, message, 2)
		otherPk, _ := makePartialSignatures(t, suite, message, 1)
		_, err := dkls23.Aggregate(suite, otherPk, message, partials...)
		require.ErrorIs(t, err, base.ErrAbort)
	})
}

type stubCosigner struct {
	suite  *ecdsa.Suite[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	pk     *ecdsa.PublicKey[*k256.Point, *k256.BaseFieldElement, *k256.Scalar]
	quorum network.Quorum
	nonce  *k256.Point
}

func (s *stubCosigner) Suite() *ecdsa.Suite[*k256.Point, *k256.BaseFieldElement, *k256.Scalar] {
	return s.suite
}

func (s *stubCosigner) PublicKey() *ecdsa.PublicKey[*k256.Point, *k256.BaseFieldElement, *k256.Scalar] {
	return s.pk
}

func (s *stubCosigner) Quorum() network.Quorum { return s.quorum }

func (s *stubCosigner) Nonce() (*k256.Point, error) {
	if s.nonce == nil {
		return nil, dkls23.ErrValidationFailed.WithMessage("not signed")
	}
	return s.nonce, nil
}

func keyed(partials []*k256PartialSignature) ds.Map[sharing.ID, *k256PartialSignature] {
	out := hashmap.NewComparable[sharing.ID, *k256PartialSignature]()
	for i, p := range partials {
		out.Put(sharing.ID(i+1), p)
	}
	return out.Freeze()
}

func TestAggregators(t *testing.T) {
	t.Parallel()

	suite, err := ecdsa.NewSuite(k256.NewCurve(), sha256.New)
	require.NoError(t, err)
	message := []byte("aggregate me")
	quorum := hashset.NewComparable[sharing.ID](1, 2, 3).Freeze()

	t.Run("cosigning aggregator accepts the quorum's shares", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 3)
		aggregator, err := dkls23.NewCosigningAggregator(&stubCosigner{suite: suite, pk: pk, quorum: quorum, nonce: partials[0].R()})
		require.NoError(t, err)
		require.True(t, aggregator.IsCosigning())
		signature, err := aggregator.Aggregate(keyed(partials), message)
		require.NoError(t, err)
		verifier, err := ecdsa.NewVerifier(suite)
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(signature, pk, message))
	})

	t.Run("cosigning aggregator needs a cosigner that has signed", func(t *testing.T) {
		t.Parallel()
		pk, _ := makePartialSignatures(t, suite, message, 1)
		_, err := dkls23.NewCosigningAggregator(&stubCosigner{suite: suite, pk: pk, quorum: quorum, nonce: nil})
		require.Error(t, err)
	})

	t.Run("cosigning aggregator attributes a nonce mismatch to its sender", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 3)
		aggregator, err := dkls23.NewCosigningAggregator(&stubCosigner{suite: suite, pk: pk, quorum: quorum, nonce: partials[0].R()})
		require.NoError(t, err)
		other, err := dkls23.NewPartialSignature(partials[1].R().Add(partials[1].R()), partials[1].U(), partials[1].W())
		require.NoError(t, err)
		partials[1] = other
		_, err = aggregator.Aggregate(keyed(partials), message)
		require.ErrorIs(t, err, base.ErrAbort)
		require.Equal(t, []sharing.ID{2}, base.GetMaliciousIdentities[sharing.ID](err))
	})

	t.Run("cosigning aggregator reports a missing share without blame", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 3)
		aggregator, err := dkls23.NewCosigningAggregator(&stubCosigner{suite: suite, pk: pk, quorum: quorum, nonce: partials[0].R()})
		require.NoError(t, err)
		_, err = aggregator.Aggregate(keyed(partials[:2]), message)
		require.ErrorIs(t, err, dkls23.ErrValidationFailed)
		require.NotErrorIs(t, err, base.ErrAbort)
		require.False(t, base.IsIdentifiableAbortError(err))
	})

	t.Run("non-cosigning aggregator cannot attribute a nonce mismatch", func(t *testing.T) {
		t.Parallel()
		pk, partials := makePartialSignatures(t, suite, message, 3)
		aggregator, err := dkls23.NewAggregator(suite, pk)
		require.NoError(t, err)
		require.False(t, aggregator.IsCosigning())
		signature, err := aggregator.Aggregate(keyed(partials), message)
		require.NoError(t, err)
		require.NotNil(t, signature)

		other, err := dkls23.NewPartialSignature(partials[2].R().Add(partials[2].R()), partials[2].U(), partials[2].W())
		require.NoError(t, err)
		partials[2] = other
		_, err = aggregator.Aggregate(keyed(partials), message)
		require.ErrorIs(t, err, base.ErrAbort)
		require.False(t, base.IsIdentifiableAbortError(err))
	})
}
