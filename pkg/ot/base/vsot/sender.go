package vsot

import (
	"crypto/subtle"
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// Sender is the sender of the Verified Simplest OT: it sends B = b·G with a
// proof of knowledge of b in round 1, derives both messages of every OT from
// the receiver's A_i in round 3 and commits to them, and checks the receiver's
// response in round 5, after which it outputs the messages.
type Sender[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	participant[G, S]

	state senderState[G, S]
}

// senderState holds the round counter, the secret exponent b, which must stay
// secret since it is reused across the batch and reveals every message, and the
// messages and commitments of the batch.
type senderState[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	round network.Round

	b           S
	bigB        G
	messages    [][2]ot.Block
	digest      [][2][]byte // H(ρ_{c,i})
	commitment0 [][]byte    // H(H(ρ_{0,i}))
}

// NewSender constructs a sender for a batch of L OTs with block messages over
// group, in the two-party session ctx, drawing its secret exponent from prng.
// It validates its inputs through newParticipant and starts at round 1.
func NewSender[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]](ctx *session.Context, group algebra.PrimeGroup[G, S], l int, prng io.Reader) (*Sender[G, S], error) {
	p, err := newParticipant(ctx, group, l, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create OT sender")
	}
	return &Sender[G, S]{
		participant: p,
		state:       senderState[G, S]{round: 1}, //nolint:exhaustruct // populated during the protocol
	}, nil
}

// Round1 samples the secret exponent b and returns B = b·G with a Fiat–Shamir
// Schnorr proof of knowledge of b on the session.
func (s *Sender[G, S]) Round1() (*Round1P2P[G, S], error) {
	if s.state.round != 1 {
		return nil, ot.ErrRound.WithMessage("running round 1 but sender expected round %d", s.state.round)
	}

	b, err := s.field.Random(s.prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot sample secret exponent")
	}
	if b.IsZero() {
		return nil, ot.ErrInvalidArgument.WithMessage("sampled secret exponent is zero")
	}
	bigB := s.group.ScalarBaseOp(b)
	proof, err := s.proveKnowledge(bigB, b)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("round 1")
	}

	s.state.b = b
	s.state.bigB = bigB
	s.state.round.IncrementBy(2)
	return &Round1P2P[G, S]{BigB: bigB, Proof: proof}, nil
}

// Round3 validates the receiver's A_i, binds the exchange to the transcript,
// derives both messages of every OT, ρ_{0,i} from b·A_i and ρ_{1,i} from
// b·(A_i − B), and returns ξ_i = H(H(ρ_{0,i})) ⊕ H(H(ρ_{1,i})). An A_i equal to
// B, which only the receiver can arrange and which would make ρ_{1,i}
// derivable by anyone, is an identifiable abort attributed to the receiver.
func (s *Sender[G, S]) Round3(r2 *Round2P2P[G, S]) (*Round3P2P[G, S], error) {
	if s.state.round != 3 {
		return nil, ot.ErrRound.WithMessage("running round 3 but sender expected round %d", s.state.round)
	}
	if r2 == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("round 2 message must not be nil")
	}
	if err := r2.Validate(s, s.copartyID); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid round 2 message")
	}

	s.bindExchange(s.state.bigB, r2.BigA)
	salt, err := s.deriveKeyAgreementSalt()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("round 3")
	}

	messages := make([][2]ot.Block, s.l)
	digests := make([][2][]byte, s.l)
	commitment0 := make([][]byte, s.l)
	xi := make([][]byte, s.l)
	for i, bigA := range r2.BigA {
		bigAMinusB := bigA.Op(s.state.bigB.OpInv())
		if bigAMinusB.IsOpIdentity() {
			return nil, base.ErrAbort.WithTag(base.IdentifiableAbortPartyIDTag, s.copartyID).WithMessage("A_%d equals B", i)
		}
		messages[i][0], err = deriveMessage(i, 0, s.state.b, bigA, salt)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot derive message 0 of OT %d", i)
		}
		messages[i][1], err = deriveMessage(i, 1, s.state.b, bigAMinusB, salt)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot derive message 1 of OT %d", i)
		}
		digests[i][0] = digest(digestLabel, salt, i, messages[i][0][:])
		digests[i][1] = digest(digestLabel, salt, i, messages[i][1][:])
		commitment0[i] = digest(commitmentLabel, salt, i, digests[i][0])
		xi[i] = xorDigests(commitment0[i], digest(commitmentLabel, salt, i, digests[i][1]))
	}

	s.state.messages = messages
	s.state.digest = digests
	s.state.commitment0 = commitment0
	s.state.round.IncrementBy(2)
	return &Round3P2P[G, S]{Xi: xi}, nil
}

// Round5 checks the receiver's ρ'_i against H(H(ρ_{0,i})) for every OT, folded
// over the batch before deciding, and on success opens the inner hashes of
// both messages and returns the sender output. A failed check is an
// identifiable abort attributed to the receiver.
func (s *Sender[G, S]) Round5(r4 *Round4P2P[G, S]) (*Round5P2P[G, S], *ot.SenderOutput, error) {
	if s.state.round != 5 {
		return nil, nil, ot.ErrRound.WithMessage("running round 5 but sender expected round %d", s.state.round)
	}
	if r4 == nil {
		return nil, nil, ot.ErrInvalidArgument.WithMessage("round 4 message must not be nil")
	}
	if err := r4.Validate(s, s.copartyID); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid round 4 message")
	}

	consistent := 1
	for i := range s.l {
		consistent &= subtle.ConstantTimeCompare(r4.RhoPrime[i], s.state.commitment0[i])
	}
	if consistent != 1 {
		return nil, nil, base.ErrAbort.WithTag(base.IdentifiableAbortPartyIDTag, s.copartyID).WithMessage("verification of the receiver's response failed")
	}

	digest0 := make([][]byte, s.l)
	digest1 := make([][]byte, s.l)
	for i := range s.l {
		digest0[i] = s.state.digest[i][0]
		digest1[i] = s.state.digest[i][1]
	}
	output, err := ot.NewSenderOutput(s.state.messages)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot build sender output")
	}
	s.state.round.IncrementBy(2)
	return &Round5P2P[G, S]{Digest0: digest0, Digest1: digest1}, output, nil
}
