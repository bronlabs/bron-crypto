package vecpedersencom_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	algebra_prop "github.com/bronlabs/bron-crypto/pkg/base/algebra/properties"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/edwards25519"
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
	"github.com/bronlabs/bron-crypto/pkg/base/prng"
	"github.com/bronlabs/bron-crypto/pkg/base/prng/pcg"
	"github.com/bronlabs/bron-crypto/pkg/commitments"
	"github.com/bronlabs/bron-crypto/pkg/commitments/testutils/properties"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
)

// propertyKeyLength is fixed so that every key drawn within one property suite
// commits to vectors of the same length.
const propertyKeyLength = 4

type (
	key[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]]        = vecpedersencom.CommitmentKey[E, S]
	trapdoor[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]]   = vecpedersencom.TrapdoorKey[E, S]
	message[S algebra.PrimeFieldElement[S]]                                       = vecpedersencom.Message[S]
	witness[S algebra.PrimeFieldElement[S]]                                       = vecpedersencom.Witness[S]
	commitment[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] = vecpedersencom.Commitment[E, S]
)

func CommitmentKeyGenerator[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *rapid.Generator[*key[E, S]] {
	tb.Helper()
	return rapid.Custom(func(t *rapid.T) *key[E, S] {
		seen := make(map[string]struct{}, propertyKeyLength+1)
		gen := algebra_prop.NonOpIdentityDomainGenerator(tb, group).Filter(func(e E) bool {
			_, dup := seen[string(e.Bytes())]
			return !dup
		})
		gs := make([]E, propertyKeyLength)
		for i := range propertyKeyLength {
			gs[i] = gen.Draw(t, fmt.Sprintf("generator g_%d", i))
			seen[string(gs[i].Bytes())] = struct{}{}
		}
		h := gen.Draw(t, "generator h")
		out, err := vecpedersencom.NewCommitmentKeyUnchecked(gs, h)
		require.NoError(t, err, "failed to create vector Pedersen commitment key")
		return out
	})
}

func TrapdoorKeyGenerator[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *rapid.Generator[*trapdoor[E, S]] {
	tb.Helper()
	return rapid.Custom(func(t *rapid.T) *trapdoor[E, S] {
		g1 := algebra_prop.NonOpIdentityDomainGenerator(tb, group).Draw(t, "generator g_1")
		sf := algebra.StructureMustBeAs[algebra.PrimeField[S]](group.ScalarStructure())
		seen := make(map[string]struct{}, propertyKeyLength)
		gen := algebra_prop.UniformDomainGenerator(tb, sf).Filter(func(l S) bool {
			_, dup := seen[string(l.Bytes())]
			return !l.IsZero() && !l.IsOne() && !dup
		})
		lambdas := make([]S, propertyKeyLength-1)
		for i := range lambdas {
			lambdas[i] = gen.Draw(t, fmt.Sprintf("lambda_%d", i+2))
			seen[string(lambdas[i].Bytes())] = struct{}{}
		}
		mu := gen.Draw(t, "mu")
		out, err := vecpedersencom.NewTrapdoorKey(g1, lambdas, mu)
		require.NoError(t, err, "failed to create vector Pedersen trapdoor key")
		return out
	})
}

func keyViews[K commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]], E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](
	tb testing.TB, k commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]],
) (algebra.PrimeGroup[E, S], algebra.PrimeField[S], int) {
	tb.Helper()
	switch kk := any(k).(type) {
	case *key[E, S]:
		return kk.CommitmentGroup(), kk.WitnessGroup(), kk.Length()
	case *trapdoor[E, S]:
		return kk.CommitmentGroup(), kk.WitnessGroup(), kk.Length()
	default:
		require.Fail(tb, "unexpected key type")
		return nil, nil, 0
	}
}

func CommitmentGenerator[K commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]], E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](
	tb testing.TB, k commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]],
) *rapid.Generator[*commitment[E, S]] {
	tb.Helper()
	group, _, _ := keyViews(tb, k)
	return rapid.Map(algebra_prop.NonOpIdentityDomainGenerator(tb, group), func(c E) *commitment[E, S] {
		out, err := vecpedersencom.NewCommitment(c)
		require.NoError(tb, err, "failed to create vector Pedersen commitment")
		return out
	})
}

func WitnessGenerator[K commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]], E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](
	tb testing.TB, k commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]],
) *rapid.Generator[*witness[S]] {
	tb.Helper()
	_, sf, _ := keyViews(tb, k)
	return rapid.Map(algebra_prop.UniformDomainGenerator(tb, sf), func(w S) *witness[S] {
		out, err := vecpedersencom.NewWitness(w)
		require.NoError(tb, err, "failed to create vector Pedersen witness")
		return out
	})
}

func MessageGenerator[K commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]], E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](
	tb testing.TB, k commitments.CommitmentKey[K, *message[S], *witness[S], *commitment[E, S]],
) *rapid.Generator[*message[S]] {
	tb.Helper()
	_, sf, length := keyViews(tb, k)
	return rapid.Map(rapid.SliceOfN(algebra_prop.UniformDomainGenerator(tb, sf), length, length), func(m []S) *message[S] {
		out, err := vecpedersencom.NewMessage(m)
		require.NoError(tb, err, "failed to create vector Pedersen message")
		return out
	})
}

func ScalarGenerator[K commitments.HomomorphicCommitmentKey[K, *message[S], *witness[S], *commitment[E, S], S], E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](
	tb testing.TB, k commitments.HomomorphicCommitmentKey[K, *message[S], *witness[S], *commitment[E, S], S],
) *rapid.Generator[S] {
	tb.Helper()
	_, sf, _ := keyViews(tb, k)
	return algebra_prop.UniformDomainGenerator(tb, sf)
}

func unsignedToScalar[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](group algebra.PrimeGroup[E, S]) func(testing.TB, algebra.UnsignedNumeric) S {
	return func(tb testing.TB, n algebra.UnsignedNumeric) S {
		tb.Helper()
		sf := algebra.StructureMustBeAs[algebra.PrimeField[S]](group.ScalarStructure())
		out, err := sf.FromBytesBEReduce(n.BytesBE())
		require.NoError(tb, err, "failed to convert unsigned numeric to scalar: %v", n.BytesBE())
		return out
	}
}

func signedToScalar[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](group algebra.PrimeGroup[E, S]) func(testing.TB, algebra.SignedNumeric) S {
	return func(tb testing.TB, n algebra.SignedNumeric) S {
		tb.Helper()
		sf := algebra.StructureMustBeAs[algebra.PrimeField[S]](group.ScalarStructure())
		z, err := num.Z().FromSignedNumeric(n)
		require.NoError(tb, err, "failed to convert signed numeric to scalar: %v", n.AbsBytesBE())
		out, err := sf.FromBytesBEReduce(n.AbsBytesBE())
		require.NoError(tb, err, "failed to convert signed numeric to scalar: %v", n.AbsBytesBE())
		if z.IsNegative() {
			out = out.Neg()
		}
		return out
	}
}

type HomomorphicCommitmentKeyProperties[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] = properties.HomomorphicCommitmentKeyProperties[
	*key[E, S], *message[S], *witness[S], *commitment[E, S], S,
]

type HomomorphicTrapdoorKeyProperties[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]] = properties.HomomorphicTrapdoorKeyProperties[
	*key[E, S], *trapdoor[E, S], *message[S], *witness[S], *commitment[E, S], S,
]

func CommitmentKeyPropertySuite[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *HomomorphicCommitmentKeyProperties[E, S] {
	tb.Helper()
	return properties.NewHomomorphicCommitmentKeyProperties(
		tb,
		prng.FuncTypeErase(pcg.NewRandomised),
		CommitmentKeyGenerator(tb, group),
		MessageGenerator,
		func(m1, m2 *message[S]) bool { return m1.Equal(m2) },
		func(w1, w2 *witness[S]) bool { return w1.Equal(w2) },
		ScalarGenerator,
		unsignedToScalar(group),
		signedToScalar(group),
	)
}

func TrapdoorKeyPropertySuite[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *HomomorphicTrapdoorKeyProperties[E, S] {
	tb.Helper()
	return properties.NewHomomorphicTrapdoorKeyProperties(
		tb,
		prng.FuncTypeErase(pcg.NewRandomised),
		TrapdoorKeyGenerator(tb, group),
		MessageGenerator,
		func(m1, m2 *message[S]) bool { return m1.Equal(m2) },
		func(w1, w2 *witness[S]) bool { return w1.Equal(w2) },
		ScalarGenerator,
		unsignedToScalar(group),
		signedToScalar(group),
	)
}

func WitnessPropertySuite[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *properties.WitnessProperties[*witness[S]] {
	tb.Helper()
	k, err := vecpedersencom.SampleCommitmentKey(group, propertyKeyLength, pcg.NewRandomised())
	require.NoError(tb, err, "failed to sample vector Pedersen commitment key")
	return &properties.WitnessProperties[*witness[S]]{
		WitnessGenerator:  WitnessGenerator(tb, k),
		WitnessesAreEqual: func(w1, w2 *witness[S]) bool { return w1.Equal(w2) },
	}
}

func MessagePropertySuite[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *properties.MessageProperties[*message[S]] {
	tb.Helper()
	k, err := vecpedersencom.SampleCommitmentKey(group, propertyKeyLength, pcg.NewRandomised())
	require.NoError(tb, err, "failed to sample vector Pedersen commitment key")
	return &properties.MessageProperties[*message[S]]{
		MessageGenerator: MessageGenerator(tb, k),
		MessagesAreEqual: func(m1, m2 *message[S]) bool { return m1.Equal(m2) },
	}
}

func CommitmentPropertySuite[E algebra.PrimeGroupElement[E, S], S algebra.PrimeFieldElement[S]](tb testing.TB, group algebra.PrimeGroup[E, S]) *properties.CommitmentProperties[*commitment[E, S]] {
	tb.Helper()
	k, err := vecpedersencom.SampleCommitmentKey(group, propertyKeyLength, pcg.NewRandomised())
	require.NoError(tb, err, "failed to sample vector Pedersen commitment key")
	return &properties.CommitmentProperties[*commitment[E, S]]{
		CommitmentGenerator: CommitmentGenerator(tb, k),
		CommitmentsAreEqual: func(c1, c2 *commitment[E, S]) bool { return c1.Equal(c2) },
	}
}

func TestCommitmentKeyProperties(t *testing.T) {
	t.Parallel()
	t.Run("secp256k1", CommitmentKeyPropertySuite(t, k256.NewCurve()).CheckAll)
	t.Run("edwards25519", CommitmentKeyPropertySuite(t, edwards25519.NewPrimeSubGroup()).CheckAll)
}

func TestTrapdoorKeyProperties(t *testing.T) {
	t.Parallel()
	t.Run("secp256k1", TrapdoorKeyPropertySuite(t, k256.NewCurve()).CheckAll)
	t.Run("edwards25519", TrapdoorKeyPropertySuite(t, edwards25519.NewPrimeSubGroup()).CheckAll)
}

func TestWitnessProperties(t *testing.T) {
	t.Parallel()
	t.Run("secp256k1", WitnessPropertySuite(t, k256.NewCurve()).CheckAll)
	t.Run("edwards25519", WitnessPropertySuite(t, edwards25519.NewPrimeSubGroup()).CheckAll)
}

func TestMessageProperties(t *testing.T) {
	t.Parallel()
	t.Run("secp256k1", MessagePropertySuite(t, k256.NewCurve()).CheckAll)
	t.Run("edwards25519", MessagePropertySuite(t, edwards25519.NewPrimeSubGroup()).CheckAll)
}

func TestCommitmentProperties(t *testing.T) {
	t.Parallel()
	t.Run("secp256k1", CommitmentPropertySuite(t, k256.NewCurve()).CheckAll)
	t.Run("edwards25519", CommitmentPropertySuite(t, edwards25519.NewPrimeSubGroup()).CheckAll)
}
