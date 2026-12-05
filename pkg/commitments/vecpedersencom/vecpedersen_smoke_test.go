package vecpedersencom_test

import (
	"github.com/bronlabs/bron-crypto/pkg/base/curves/k256"
	"github.com/bronlabs/bron-crypto/pkg/commitments"
	"github.com/bronlabs/bron-crypto/pkg/commitments/vecpedersencom"
)

func _() {
	var (
		_ commitments.HomomorphicCommitmentKey[
			*vecpedersencom.CommitmentKey[*k256.Point, *k256.Scalar],
			*vecpedersencom.Message[*k256.Scalar],
			*vecpedersencom.Witness[*k256.Scalar],
			*vecpedersencom.Commitment[*k256.Point, *k256.Scalar],
			*k256.Scalar,
		] = (*vecpedersencom.CommitmentKey[*k256.Point, *k256.Scalar])(nil)
		_ commitments.HomomorphicTrapdoorKey[
			*vecpedersencom.CommitmentKey[*k256.Point, *k256.Scalar],
			*vecpedersencom.TrapdoorKey[*k256.Point, *k256.Scalar],
			*vecpedersencom.Message[*k256.Scalar],
			*vecpedersencom.Witness[*k256.Scalar],
			*vecpedersencom.Commitment[*k256.Point, *k256.Scalar],
			*k256.Scalar,
		] = (*vecpedersencom.TrapdoorKey[*k256.Point, *k256.Scalar])(nil)
	)
}
