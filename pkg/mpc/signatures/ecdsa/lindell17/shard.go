package lindell17

import (
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/curves"
	ds "github.com/bronlabs/bron-crypto/pkg/base/datastructures"
	"github.com/bronlabs/bron-crypto/pkg/base/datastructures/hashmap"
	"github.com/bronlabs/bron-crypto/pkg/base/serde"
	"github.com/bronlabs/bron-crypto/pkg/commitments/intcom"
	"github.com/bronlabs/bron-crypto/pkg/encryption/paillier"
	"github.com/bronlabs/bron-crypto/pkg/mpc"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	sigecdsa "github.com/bronlabs/bron-crypto/pkg/signatures/ecdsa"
)

// AuxiliaryInfo holds the local Paillier secret key, the local
// integer-commitment parameters and the local encrypted MSP share components,
// and, for each qualified two-party peer, the peer's Paillier public key,
// integer-commitment parameters and encrypted MSP share components. The
// Paillier secret key is trapdoor material and must be kept secret.
//
// The integer-commitment parameters are those of the partial-signature proof
// of signing: a party verifies proofs under its own parameters when it is the
// primary and proves under the primary's parameters when it is the secondary.
// The local encrypted components let the primary recompute the scaled key
// ciphertext the proof refers to.
type AuxiliaryInfo struct {
	paillierSecretKey  *paillier.SecretKey
	commitmentKey      *intcom.CommitmentKey
	encryptedShare     []*paillier.Ciphertext
	paillierPublicKeys ds.Map[sharing.ID, *paillier.PublicKey]
	commitmentKeys     ds.Map[sharing.ID, *intcom.CommitmentKey]
	encryptedShares    ds.Map[sharing.ID, []*paillier.Ciphertext]
}

type auxiliaryInfoDTO struct {
	PaillierSecretKey  *paillier.SecretKey                   `cbor:"paillierSecretKey"`
	CommitmentKey      *intcom.CommitmentKey                 `cbor:"commitmentKey"`
	EncryptedShare     []*paillier.Ciphertext                `cbor:"encryptedShare"`
	PaillierPublicKeys map[sharing.ID]*paillier.PublicKey    `cbor:"paillierPublicKeys"`
	CommitmentKeys     map[sharing.ID]*intcom.CommitmentKey  `cbor:"commitmentKeys"`
	EncryptedShares    map[sharing.ID][]*paillier.Ciphertext `cbor:"encryptedShares"`
}

// PaillierSecretKey returns the local Paillier secret key. It is trapdoor
// material and must be kept secret.
func (a *AuxiliaryInfo) PaillierSecretKey() *paillier.SecretKey {
	if a == nil {
		return nil
	}
	return a.paillierSecretKey
}

// CommitmentKey returns the local integer-commitment parameters, under which
// this party verifies partial-signature proofs as the primary.
func (a *AuxiliaryInfo) CommitmentKey() *intcom.CommitmentKey {
	if a == nil {
		return nil
	}
	return a.commitmentKey
}

// EncryptedShare returns a copy of the local encrypted MSP share-component
// vector under the local Paillier key.
func (a *AuxiliaryInfo) EncryptedShare() []*paillier.Ciphertext {
	if a == nil {
		return nil
	}
	return slices.Clone(a.encryptedShare)
}

// PaillierPublicKeys returns the qualified peers' Paillier public keys.
func (a *AuxiliaryInfo) PaillierPublicKeys() ds.Map[sharing.ID, *paillier.PublicKey] {
	if a == nil {
		return nil
	}
	return a.paillierPublicKeys
}

// CommitmentKeys returns the qualified peers' integer-commitment parameters,
// under which this party proves partial signatures as the secondary.
func (a *AuxiliaryInfo) CommitmentKeys() ds.Map[sharing.ID, *intcom.CommitmentKey] {
	if a == nil {
		return nil
	}
	return a.commitmentKeys
}

// EncryptedShares returns copies of the qualified peers' encrypted MSP
// share-component vectors, keyed by shareholder ID.
func (a *AuxiliaryInfo) EncryptedShares() ds.Map[sharing.ID, []*paillier.Ciphertext] {
	if a == nil {
		return nil
	}
	out := hashmap.NewComparable[sharing.ID, []*paillier.Ciphertext]()
	for id, ciphertexts := range a.encryptedShares.Iter() {
		out.Put(id, slices.Clone(ciphertexts))
	}
	return out.Freeze()
}

// Equal reports whether two AuxiliaryInfo values are identical.
func (a *AuxiliaryInfo) Equal(other *AuxiliaryInfo) bool {
	if a == nil || other == nil {
		return a == other
	}
	if !a.paillierSecretKey.Equal(other.paillierSecretKey) || !a.commitmentKey.Equal(other.commitmentKey) {
		return false
	}
	if len(a.encryptedShare) != len(other.encryptedShare) {
		return false
	}
	for i, ciphertext := range a.encryptedShare {
		if !ciphertext.Equal(other.encryptedShare[i]) {
			return false
		}
	}
	if a.paillierPublicKeys.Size() != other.paillierPublicKeys.Size() ||
		a.commitmentKeys.Size() != other.commitmentKeys.Size() ||
		a.encryptedShares.Size() != other.encryptedShares.Size() {

		return false
	}

	for id, publicKey := range a.paillierPublicKeys.Iter() {
		otherPublicKey, ok := other.paillierPublicKeys.Get(id)
		if !ok || !publicKey.Equal(otherPublicKey) {
			return false
		}
	}
	for id, commitmentKey := range a.commitmentKeys.Iter() {
		otherCommitmentKey, ok := other.commitmentKeys.Get(id)
		if !ok || !commitmentKey.Equal(otherCommitmentKey) {
			return false
		}
	}
	for id, ciphertexts := range a.encryptedShares.Iter() {
		otherCiphertexts, ok := other.encryptedShares.Get(id)
		if !ok || len(ciphertexts) != len(otherCiphertexts) {
			return false
		}
		for i, ciphertext := range ciphertexts {
			if !ciphertext.Equal(otherCiphertexts[i]) {
				return false
			}
		}
	}

	return true
}

// MarshalCBOR serialises the auxiliary information, including the local
// Paillier trapdoor material.
func (a *AuxiliaryInfo) MarshalCBOR() ([]byte, error) {
	if a == nil {
		return nil, ErrInvalidArgument.WithMessage("auxiliary information is nil")
	}
	paillierPublicKeys := make(map[sharing.ID]*paillier.PublicKey, a.paillierPublicKeys.Size())
	for id, publicKey := range a.paillierPublicKeys.Iter() {
		paillierPublicKeys[id] = publicKey
	}
	commitmentKeys := make(map[sharing.ID]*intcom.CommitmentKey, a.commitmentKeys.Size())
	for id, commitmentKey := range a.commitmentKeys.Iter() {
		commitmentKeys[id] = commitmentKey
	}
	encryptedShares := make(map[sharing.ID][]*paillier.Ciphertext, a.encryptedShares.Size())
	for id, ciphertexts := range a.encryptedShares.Iter() {
		encryptedShares[id] = slices.Clone(ciphertexts)
	}
	dto := &auxiliaryInfoDTO{
		PaillierSecretKey:  a.paillierSecretKey,
		CommitmentKey:      a.commitmentKey,
		EncryptedShare:     slices.Clone(a.encryptedShare),
		PaillierPublicKeys: paillierPublicKeys,
		CommitmentKeys:     commitmentKeys,
		EncryptedShares:    encryptedShares,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal Lindell17 auxiliary information")
	}
	return data, nil
}

// UnmarshalCBOR deserialises and validates the auxiliary information. The
// decoded Paillier secret key is trapdoor material and must be kept secret.
func (a *AuxiliaryInfo) UnmarshalCBOR(data []byte) error {
	if a == nil {
		return ErrInvalidArgument.WithMessage("auxiliary information is nil")
	}
	dto, err := serde.UnmarshalCBOR[*auxiliaryInfoDTO](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal Lindell17 auxiliary information")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("auxiliary information DTO is nil")
	}
	if dto.PaillierPublicKeys == nil || dto.CommitmentKeys == nil || dto.EncryptedShares == nil {
		return ErrInvalidArgument.WithMessage("auxiliary information maps are nil")
	}
	auxInfo, err := NewAuxiliaryInfo(
		dto.PaillierSecretKey,
		dto.CommitmentKey,
		dto.EncryptedShare,
		hashmap.NewImmutableComparableFromNativeLike(dto.PaillierPublicKeys),
		hashmap.NewImmutableComparableFromNativeLike(dto.CommitmentKeys),
		hashmap.NewImmutableComparableFromNativeLike(dto.EncryptedShares),
	)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to create AuxiliaryInfo from deserialised data")
	}
	*a = *auxInfo
	return nil
}

// NewAuxiliaryInfo constructs and validates Lindell17 auxiliary information.
func NewAuxiliaryInfo(
	paillierSecretKey *paillier.SecretKey,
	commitmentKey *intcom.CommitmentKey,
	encryptedShare []*paillier.Ciphertext,
	paillierPublicKeys ds.Map[sharing.ID, *paillier.PublicKey],
	commitmentKeys ds.Map[sharing.ID, *intcom.CommitmentKey],
	encryptedShares ds.Map[sharing.ID, []*paillier.Ciphertext],
) (*AuxiliaryInfo, error) {
	if paillierSecretKey == nil {
		return nil, ErrInvalidArgument.WithMessage("paillier secret key is nil")
	}
	if paillierSecretKey.Group() == nil {
		return nil, ErrInvalidArgument.WithMessage("paillier secret key is invalid")
	}
	if commitmentKey == nil || commitmentKey.S() == nil || commitmentKey.T() == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment key is nil or invalid")
	}
	if len(encryptedShare) == 0 {
		return nil, ErrInvalidArgument.WithMessage("encrypted share is empty")
	}
	for i, ciphertext := range encryptedShare {
		if ciphertext == nil || ciphertext.Value() == nil || !paillierSecretKey.CiphertextGroup().Contains(ciphertext.Value()) {
			return nil, ErrInvalidArgument.WithMessage("local encrypted share component %d is nil or uses the wrong paillier key", i)
		}
	}
	if paillierPublicKeys == nil {
		return nil, ErrInvalidArgument.WithMessage("paillier public keys map is nil")
	}
	if commitmentKeys == nil {
		return nil, ErrInvalidArgument.WithMessage("commitment keys map is nil")
	}
	if encryptedShares == nil {
		return nil, ErrInvalidArgument.WithMessage("encrypted shares map is nil")
	}
	publicKeyIDs := paillierPublicKeys.Keys()
	commitmentKeyIDs := commitmentKeys.Keys()
	encryptedShareIDs := encryptedShares.Keys()
	slices.Sort(publicKeyIDs)
	slices.Sort(commitmentKeyIDs)
	slices.Sort(encryptedShareIDs)
	if !slices.Equal(publicKeyIDs, encryptedShareIDs) || !slices.Equal(publicKeyIDs, commitmentKeyIDs) {
		return nil, ErrInvalidArgument.WithMessage("paillier public keys, commitment keys and encrypted shares maps must have the same keys")
	}

	publicKeys := hashmap.NewComparable[sharing.ID, *paillier.PublicKey]()
	peerCommitmentKeys := hashmap.NewComparable[sharing.ID, *intcom.CommitmentKey]()
	ciphertextMap := hashmap.NewComparable[sharing.ID, []*paillier.Ciphertext]()
	for id, publicKey := range paillierPublicKeys.Iter() {
		if publicKey == nil || publicKey.Group() == nil {
			return nil, ErrInvalidArgument.WithMessage("paillier public key for shareholder %d is nil or invalid", id)
		}
		peerCommitmentKey, _ := commitmentKeys.Get(id)
		if peerCommitmentKey == nil || peerCommitmentKey.S() == nil || peerCommitmentKey.T() == nil {
			return nil, ErrInvalidArgument.WithMessage("commitment key for shareholder %d is nil or invalid", id)
		}
		ciphertexts, _ := encryptedShares.Get(id)
		if len(ciphertexts) == 0 {
			return nil, ErrInvalidArgument.WithMessage("encrypted share for shareholder %d is nil or empty", id)
		}
		for i, ciphertext := range ciphertexts {
			if ciphertext == nil {
				return nil, ErrInvalidArgument.WithMessage("encrypted share component %d for shareholder %d is nil", i, id)
			}
			if ciphertext.Value() == nil || !publicKey.CiphertextGroup().Contains(ciphertext.Value()) {
				return nil, ErrInvalidArgument.WithMessage("encrypted share component %d for shareholder %d uses the wrong paillier key", i, id)
			}
		}
		publicKeys.Put(id, publicKey)
		peerCommitmentKeys.Put(id, peerCommitmentKey)
		ciphertextMap.Put(id, slices.Clone(ciphertexts))
	}

	return &AuxiliaryInfo{
		paillierSecretKey:  paillierSecretKey,
		commitmentKey:      commitmentKey,
		encryptedShare:     slices.Clone(encryptedShare),
		paillierPublicKeys: publicKeys.Freeze(),
		commitmentKeys:     peerCommitmentKeys.Freeze(),
		encryptedShares:    ciphertextMap.Freeze(),
	}, nil
}

// Shard holds an MSP-based ECDSA share and Lindell17 auxiliary information. The
// MSP share and Paillier secret key are secret material.
type Shard[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	mpc.BaseShard[P, S]
	AuxiliaryInfo
}

// NewShard constructs a Lindell17 shard and validates that the local
// encrypted share and that of every peer in a qualified two-party quorum
// have one ciphertext per raw share component.
func NewShard[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]](
	baseShard *mpc.BaseShard[P, S],
	auxInfo *AuxiliaryInfo,
) (*Shard[P, B, S], error) {
	if baseShard == nil {
		return nil, ErrInvalidArgument.WithMessage("base shard is nil")
	}
	if auxInfo == nil {
		return nil, ErrInvalidArgument.WithMessage("auxiliary information is nil")
	}
	if baseShard.Share() == nil || baseShard.MSP() == nil || baseShard.VerificationVector() == nil {
		return nil, ErrInvalidArgument.WithMessage("base shard is invalid")
	}
	validatedBaseShard, err := mpc.NewBaseShard(
		baseShard.Share(),
		baseShard.VerificationVector(),
		baseShard.MSP(),
	)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("base shard is invalid")
	}
	validatedAuxInfo, err := NewAuxiliaryInfo(
		auxInfo.paillierSecretKey,
		auxInfo.commitmentKey,
		auxInfo.encryptedShare,
		auxInfo.paillierPublicKeys,
		auxInfo.commitmentKeys,
		auxInfo.encryptedShares,
	)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("auxiliary information is invalid")
	}
	baseShard = validatedBaseShard
	auxInfo = validatedAuxInfo

	shareholders := baseShard.MSP().Shareholders()
	selfID := baseShard.Share().ID()
	ownPublicShare, ok := baseShard.PublicKeyShares().Get(selfID)
	if !ok || ownPublicShare == nil || len(ownPublicShare.Value()) != len(auxInfo.encryptedShare) {
		return nil, ErrInvalidArgument.WithMessage("local encrypted share component count does not match MSP share")
	}
	expectedPeers := make([]sharing.ID, 0, shareholders.Size()-1)
	for id := range shareholders.Iter() {
		if id == selfID || !baseShard.MSP().Accepts(selfID, id) {
			continue
		}
		expectedPeers = append(expectedPeers, id)
	}
	slices.Sort(expectedPeers)
	publicKeyIDs := auxInfo.paillierPublicKeys.Keys()
	encryptedShareIDs := auxInfo.encryptedShares.Keys()
	slices.Sort(publicKeyIDs)
	slices.Sort(encryptedShareIDs)
	if !slices.Equal(publicKeyIDs, expectedPeers) {
		return nil, ErrInvalidArgument.WithMessage("paillier public key keys do not match qualified peers")
	}
	if !slices.Equal(encryptedShareIDs, expectedPeers) {
		return nil, ErrInvalidArgument.WithMessage("encrypted share keys do not match qualified peers")
	}
	commitmentKeyIDs := auxInfo.commitmentKeys.Keys()
	slices.Sort(commitmentKeyIDs)
	if !slices.Equal(commitmentKeyIDs, expectedPeers) {
		return nil, ErrInvalidArgument.WithMessage("commitment key keys do not match qualified peers")
	}

	for _, id := range expectedPeers {
		publicKey, _ := auxInfo.paillierPublicKeys.Get(id)
		ciphertexts, _ := auxInfo.encryptedShares.Get(id)
		publicShare, ok := baseShard.PublicKeyShares().Get(id)
		if !ok || publicShare == nil || len(publicShare.Value()) == 0 {
			return nil, ErrInvalidArgument.WithMessage("missing lifted MSP share for shareholder %d", id)
		}
		if len(ciphertexts) != len(publicShare.Value()) {
			return nil, ErrInvalidArgument.WithMessage("encrypted share component count for shareholder %d does not match MSP share", id)
		}
		if publicKey == nil {
			return nil, ErrInvalidArgument.WithMessage("invalid encrypted share for shareholder %d", id)
		}
		for _, ciphertext := range ciphertexts {
			if ciphertext == nil || !ciphertext.Group().Equal(publicKey.CiphertextGroup()) {
				return nil, ErrInvalidArgument.WithMessage("invalid encrypted share for shareholder %d", id)
			}
		}
	}

	return &Shard[P, B, S]{
		BaseShard:     *baseShard,
		AuxiliaryInfo: *auxInfo,
	}, nil
}

// PublicKey returns the aggregate ECDSA public key.
func (s *Shard[P, B, S]) PublicKey() *sigecdsa.PublicKey[P, B, S] {
	publicKey, err := sigecdsa.NewPublicKey(s.PublicKeyValue())
	if err != nil {
		panic(err) // The validated base shard always contains a valid public key.
	}
	return publicKey
}

// Equal reports whether two shards are identical.
func (s *Shard[P, B, S]) Equal(other *Shard[P, B, S]) bool {
	if s == nil || other == nil {
		return s == other
	}
	return s.BaseShard.Equal(&other.BaseShard) && s.AuxiliaryInfo.Equal(&other.AuxiliaryInfo)
}

type shardDTO[P curves.Point[P, B, S], B algebra.PrimeFieldElement[B], S algebra.PrimeFieldElement[S]] struct {
	Base *mpc.BaseShard[P, S] `cbor:"base"`
	Aux  *AuxiliaryInfo       `cbor:"auxiliaryInfo"`
}

// MarshalCBOR serialises the shard, including its secret share and Paillier
// trapdoor material.
func (s *Shard[P, B, S]) MarshalCBOR() ([]byte, error) {
	if s == nil {
		return nil, ErrInvalidArgument.WithMessage("shard is nil")
	}
	dto := &shardDTO[P, B, S]{
		Base: &s.BaseShard,
		Aux:  &s.AuxiliaryInfo,
	}
	data, err := serde.MarshalCBOR(dto)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to marshal Lindell17 shard")
	}
	return data, nil
}

// UnmarshalCBOR deserialises a shard and revalidates the base-shard and
// auxiliary-information binding.
func (s *Shard[P, B, S]) UnmarshalCBOR(data []byte) error {
	if s == nil {
		return ErrInvalidArgument.WithMessage("shard is nil")
	}
	dto, err := serde.UnmarshalCBOR[*shardDTO[P, B, S]](data)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to unmarshal Lindell17 shard")
	}
	if dto == nil {
		return ErrInvalidArgument.WithMessage("shard DTO is nil")
	}
	shard, err := NewShard(
		dto.Base,
		dto.Aux,
	)
	if err != nil {
		return errs.Wrap(err).WithMessage("failed to create Shard from deserialised data")
	}
	*s = *shard
	return nil
}
