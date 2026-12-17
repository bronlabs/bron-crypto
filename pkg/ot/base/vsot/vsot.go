package vsot

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/ot"
	dlogschnorr "github.com/bronlabs/bron-crypto/pkg/proofs/dlog/schnorr"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler"
	"github.com/bronlabs/bron-crypto/pkg/proofs/sigma/compiler/fiatshamir"
)

const (
	protocolDomainSeparator = "BRON_CRYPTO-VSOT-%d-%d"
	bigBLabel               = "BRON_CRYPTO-VSOT-B-"
	bigALabel               = "BRON_CRYPTO-VSOT-A-"
	kaSaltLabel             = "BRON_CRYPTO-VSOT-KA-SALT-"
	kaKeyLabel              = "BRON_CRYPTO-VSOT-ECDHKA-"
	digestLabel             = "BRON_CRYPTO-VSOT-DIGEST-"
	commitmentLabel         = "BRON_CRYPTO-VSOT-COMMITMENT-"
	kaSaltLength            = 32

	// DigestSize is the size of the hashes ξ_i, ρ'_i and H(ρ_{c,i}) of the
	// verification rounds, SHA-256 outputs.
	DigestSize = sha256.Size
	// MaxBatch bounds the batch length L below the CBOR array limit. The
	// receiver's round-2 message contains one group element per OT.
	MaxBatch = 1 << 16
)

// participant holds what both roles share: the two-party session and the
// counterparty's identifier, the prime-order group and its scalar field, the
// batch length L (number of OTs, a positive multiple of 8 as in ot; the
// message length K is BlockBits) and the randomness source.
type participant[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	ctx       *session.Context
	copartyID sharing.ID
	group     algebra.PrimeGroup[G, S]
	field     algebra.PrimeField[S]
	l         int
	prng      io.Reader
}

// newParticipant validates the common inputs of both roles: a non-nil session
// with exactly two parties, a non-nil group whose scalar structure is a prime
// field, L a positive multiple of 8 at most MaxBatch, and a non-nil prng,
// which must be cryptographically secure since it generates the secret
// exponents. It appends the protocol's domain separator, parameterised by the
// message length K = BlockBits and L, to the session transcript.
func newParticipant[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]](ctx *session.Context, group algebra.PrimeGroup[G, S], l int, prng io.Reader) (participant[G, S], error) {
	var nilParticipant participant[G, S]
	if ctx == nil {
		return nilParticipant, ot.ErrInvalidArgument.WithMessage("session context must not be nil")
	}
	if size := ctx.Quorum().Size(); size != 2 {
		return nilParticipant, ot.ErrInvalidArgument.WithMessage("quorum has %d parties, expected 2", size)
	}
	if utils.IsNil(group) {
		return nilParticipant, ot.ErrInvalidArgument.WithMessage("group must not be nil")
	}
	field, ok := group.ScalarStructure().(algebra.PrimeField[S])
	if !ok {
		return nilParticipant, ot.ErrInvalidArgument.WithMessage("group scalar structure must be a prime field")
	}
	if l <= 0 || l%8 != 0 || l > MaxBatch {
		return nilParticipant, ot.ErrInvalidArgument.WithMessage("batch length L must be a positive multiple of 8 at most %d, got %d", MaxBatch, l)
	}
	if prng == nil {
		return nilParticipant, ot.ErrInvalidArgument.WithMessage("prng must not be nil")
	}

	ctx.Transcript().AppendDomainSeparator(fmt.Sprintf(protocolDomainSeparator, ot.BlockBits, l))
	// The session guarantees its holder is in the quorum, so a quorum of two
	// leaves exactly one other party.
	return participant[G, S]{
		ctx:       ctx,
		copartyID: slices.Collect(ctx.OtherPartiesOrdered())[0],
		group:     group,
		field:     field,
		l:         l,
		prng:      prng,
	}, nil
}

// proveKnowledge returns a Fiat–Shamir Schnorr proof of knowledge of b behind
// B = b·G, run on the session so that the proof is bound to it.
func (p *participant[G, S]) proveKnowledge(bigB G, b S) (compiler.NIZKPoKProof, error) {
	protocol, err := dlogschnorr.NewProtocol(p.group.ScalarBaseOp(p.field.One()), p.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the discrete-log protocol")
	}
	fs, err := fiatshamir.NewCompiler(protocol)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the Fiat–Shamir compiler")
	}
	prover, err := fs.NewProver(p.ctx)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create the prover")
	}
	proof, err := prover.Prove(dlogschnorr.NewStatement(bigB), dlogschnorr.NewWitness(b))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot prove knowledge of b")
	}
	return proof, nil
}

// verifyKnowledge verifies the proof of knowledge of b behind B on the
// session, mirroring proveKnowledge.
func (p *participant[G, S]) verifyKnowledge(bigB G, proof compiler.NIZKPoKProof) error {
	protocol, err := dlogschnorr.NewProtocol(p.group.ScalarBaseOp(p.field.One()), p.prng)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the discrete-log protocol")
	}
	fs, err := fiatshamir.NewCompiler(protocol)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the Fiat–Shamir compiler")
	}
	verifier, err := fs.NewVerifier(p.ctx)
	if err != nil {
		return errs.Wrap(err).WithMessage("cannot create the verifier")
	}
	if err := verifier.Verify(dlogschnorr.NewStatement(bigB), proof); err != nil {
		return errs.Wrap(err).WithMessage("invalid proof of knowledge of b")
	}
	return nil
}

// bindExchange appends B and every A_i to the transcript, in the same order
// on both sides, before the key-agreement salt is extracted from it.
func (p *participant[G, S]) bindExchange(bigB G, bigA []G) {
	p.ctx.Transcript().AppendBytes(bigBLabel, bigB.Bytes())
	encoded := make([][]byte, len(bigA))
	for i, a := range bigA {
		encoded[i] = a.Bytes()
	}
	p.ctx.Transcript().AppendBytes(bigALabel, encoded...)
}

// deriveKeyAgreementSalt extracts the HKDF salt of the key agreement from the
// transcript, so that every derived message is bound to the whole exchange.
func (p *participant[G, S]) deriveKeyAgreementSalt() ([]byte, error) {
	salt, err := p.ctx.Transcript().ExtractBytes(kaSaltLabel, kaSaltLength)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot extract key-agreement salt from transcript")
	}
	return salt, nil
}

// deriveMessage is the key derivation of the Simplest OT with the tag i ‖ j
// of the OT instance and branch: HKDF-SHA256 over the encoding of the shared
// Diffie–Hellman point, the tag in the HKDF info and the transcript salt,
// giving one block. local is the caller's secret exponent (b for the sender,
// a_i for the receiver) and remote the other party's group element (A_i or
// A_i − B for the sender, B for the receiver), which must not be the identity
// since the identity yields a shared point known to everyone. Constant-time
// behaviour in local relies on the group's ScalarOp implementation.
func deriveMessage[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]](i int, branch byte, local S, remote G, salt []byte) (ot.Block, error) {
	var key ot.Block
	if utils.IsNil(local) || local.IsZero() {
		return key, ot.ErrInvalidArgument.WithMessage("local exponent must not be nil or zero")
	}
	if utils.IsNil(remote) || remote.IsOpIdentity() {
		return key, ot.ErrInvalidArgument.WithMessage("remote element must not be nil or the identity")
	}
	shared := remote.ScalarOp(local)
	if shared.IsOpIdentity() {
		return key, ot.ErrInvalidArgument.WithMessage("shared point is the identity")
	}
	tag := binary.LittleEndian.AppendUint32([]byte{branch}, uint32(i))
	info := string(slices.Concat([]byte(kaKeyLabel), tag))
	raw, err := hkdf.Key(sha256.New, shared.Bytes(), salt, info, ot.BlockBytes)
	if err != nil {
		return key, errs.Wrap(err).WithMessage("cannot derive message of %d bits with HKDF", ot.BlockBits)
	}
	copy(key[:], raw)
	return key, nil
}

// digest is the hash H of the verification rounds, SHA-256 over a label, the
// key-agreement salt of the session, the little-endian OT index and the
// data: the inner hash H(ρ) under digestLabel and the outer hash H(H(ρ))
// under commitmentLabel. The salt, kaSaltLength bytes extracted from the
// transcript after B and every A_i are bound to it, gives every session its
// own hash domain: the sender publishes H(ρ) of both 128-bit pads in round 5,
// and without the salt the same label and index across T sessions would make
// recovering an unchosen pad a 2^128/T multi-target preimage search.
func digest(label string, salt []byte, i int, data []byte) []byte {
	in := slices.Concat([]byte(label), salt, binary.LittleEndian.AppendUint32(nil, uint32(i)), data)
	sum := sha256.Sum256(in)
	return sum[:]
}

// xorDigests returns x ⊕ y for two digests of equal length.
func xorDigests(x, y []byte) []byte {
	out := make([]byte, len(x))
	subtle.XORBytes(out, x, y)
	return out
}

// validateDigests checks that digests holds exactly L hashes of DigestSize.
func validateDigests(digests [][]byte, l int, name string) error {
	if len(digests) != l {
		return ot.ErrValidation.WithMessage("message holds %d %s, expected %d", len(digests), name, l)
	}
	for i, d := range digests {
		if len(d) != DigestSize {
			return ot.ErrValidation.WithMessage("%s %d holds %d bytes, expected %d", name, i, len(d), DigestSize)
		}
	}
	return nil
}
