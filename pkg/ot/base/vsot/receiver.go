package vsot

import (
	"crypto/subtle"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/mpc/session"
	"github.com/bronlabs/bron-crypto/pkg/network"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// Receiver is the receiver of the Verified Simplest OT: it verifies the
// sender's proof and encodes its choice bits into A_i = a_i·G + ω_i·B in round
// 2, deriving its chosen message of every OT, answers the sender's commitment
// in round 4 and checks the sender's openings in round 6, after which it
// outputs the messages.
type Receiver[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	participant[G, S]

	state receiverState[G, S]
}

// receiverState holds the round counter, the choice bits, which must stay
// secret, the chosen messages and their hashes, the key-agreement salt the
// hashes are domain-separated with, and the sender's ξ_i.
type receiverState[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]] struct {
	round network.Round

	choices    ot.Choices
	messages   []ot.Block
	salt       []byte
	digest     [][]byte // H(ρ_{ω_i,i})
	commitment [][]byte // H(H(ρ_{ω_i,i}))
	xi         [][]byte
}

// NewReceiver constructs a receiver for a batch of L OTs with block messages
// over group, in the two-party session ctx, drawing its secret exponents from
// prng. It validates its inputs through newParticipant and starts at round 2.
func NewReceiver[G algebra.PrimeGroupElement[G, S], S algebra.PrimeFieldElement[S]](ctx *session.Context, group algebra.PrimeGroup[G, S], l int, prng io.Reader) (*Receiver[G, S], error) {
	p, err := newParticipant(ctx, group, l, prng)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot create OT receiver")
	}
	return &Receiver[G, S]{
		participant: p,
		state:       receiverState[G, S]{round: 2}, //nolint:exhaustruct // populated during the protocol
	}, nil
}

// Round2 verifies the sender's proof of knowledge of b, then for every OT i
// samples a_i, sends A_i = a_i·G + ω_i·B and derives its chosen message
// ρ_{ω_i,i} from a_i·B, with the exchange bound to the transcript first. The
// encoding of ω_i into A_i is a scalar multiplication by 0 or 1, constant time
// as far as the group's ScalarOp is.
func (r *Receiver[G, S]) Round2(r1 *Round1P2P[G, S], choices ot.Choices) (*Round2P2P[G, S], error) {
	if r.state.round != 2 {
		return nil, ot.ErrRound.WithMessage("running round 2 but receiver expected round %d", r.state.round)
	}
	if r1 == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("round 1 message must not be nil")
	}
	if err := r1.Validate(r, r.copartyID); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid round 1 message")
	}
	if choices.BitLen() != r.l {
		return nil, ot.ErrInvalidArgument.WithMessage("choices holds %d bits, expected %d", choices.BitLen(), r.l)
	}
	choices = slices.Clone(choices)

	if err := r.verifyKnowledge(r1.BigB, r1.Proof); err != nil {
		return nil, errs.Join(base.ErrAbort, errs.Wrap(err)).WithTag(base.IdentifiableAbortPartyIDTag, r.copartyID).WithMessage("round 2")
	}

	var err error
	a := make([]S, r.l)
	bigA := make([]G, r.l)
	for i := range r.l {
		a[i], err = r.field.Random(r.prng)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot sample exponent of OT %d", i)
		}
		if a[i].IsZero() {
			return nil, ot.ErrInvalidArgument.WithMessage("sampled exponent of OT %d is zero", i)
		}
		omega := r.field.FromUint64(uint64(choices.Bit(i)))
		bigA[i] = r.group.ScalarBaseOp(a[i]).Op(r1.BigB.ScalarOp(omega))
	}

	r.bindExchange(r1.BigB, bigA)
	salt, err := r.deriveKeyAgreementSalt()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("round 2")
	}
	messages := make([]ot.Block, r.l)
	digests := make([][]byte, r.l)
	commitments := make([][]byte, r.l)
	for i := range r.l {
		messages[i], err = deriveMessage(i, choices.Bit(i), a[i], r1.BigB, salt)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot derive message of OT %d", i)
		}
		digests[i] = digest(digestLabel, salt, i, messages[i][:])
		commitments[i] = digest(commitmentLabel, salt, i, digests[i])
	}

	r.state.choices = choices
	r.state.messages = messages
	r.state.salt = salt
	r.state.digest = digests
	r.state.commitment = commitments
	r.state.round.IncrementBy(2)
	return &Round2P2P[G, S]{BigA: bigA}, nil
}

// Round4 answers the sender's commitments with ρ'_i = H(H(ρ_{ω_i,i})) ⊕ ω_i·ξ_i,
// which equals H(H(ρ_{0,i})) on either branch; the choice bit enters only
// through a mask.
func (r *Receiver[G, S]) Round4(r3 *Round3P2P[G, S]) (*Round4P2P[G, S], error) {
	if r.state.round != 4 {
		return nil, ot.ErrRound.WithMessage("running round 4 but receiver expected round %d", r.state.round)
	}
	if r3 == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("round 3 message must not be nil")
	}
	if err := r3.Validate(r, r.copartyID); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid round 3 message")
	}

	rhoPrime := make([][]byte, r.l)
	for i := range r.l {
		masked := ct.CSelectInts(ct.Choice(r.state.choices.Bit(i)), make([]byte, DigestSize), r3.Xi[i])
		rhoPrime[i] = xorDigests(r.state.commitment[i], masked)
	}

	r.state.xi = r3.Xi
	r.state.round.IncrementBy(2)
	return &Round4P2P[G, S]{RhoPrime: rhoPrime}, nil
}

// Round6 checks the sender's openings: the opening of the chosen branch must
// equal H(ρ_{ω_i,i}) and the two openings must hash to ξ_i, for every OT,
// folded over the batch before deciding. On success it returns the receiver
// output. A failed check is an identifiable abort attributed to the sender.
func (r *Receiver[G, S]) Round6(r5 *Round5P2P[G, S]) (*ot.ReceiverOutput, error) {
	if r.state.round != 6 {
		return nil, ot.ErrRound.WithMessage("running round 6 but receiver expected round %d", r.state.round)
	}
	if r5 == nil {
		return nil, ot.ErrInvalidArgument.WithMessage("round 5 message must not be nil")
	}
	if err := r5.Validate(r, r.copartyID); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid round 5 message")
	}

	consistent := 1
	for i := range r.l {
		chosen := ct.CSelectInts(ct.Choice(r.state.choices.Bit(i)), r5.Digest0[i], r5.Digest1[i])
		consistent &= subtle.ConstantTimeCompare(chosen, r.state.digest[i])
		xi := xorDigests(digest(commitmentLabel, r.state.salt, i, r5.Digest0[i]), digest(commitmentLabel, r.state.salt, i, r5.Digest1[i]))
		consistent &= subtle.ConstantTimeCompare(xi, r.state.xi[i])
	}
	if consistent != 1 {
		return nil, base.ErrAbort.WithTag(base.IdentifiableAbortPartyIDTag, r.copartyID).WithMessage("verification of the sender's openings failed")
	}

	output, err := ot.NewReceiverOutput(r.state.choices, r.state.messages)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot build receiver output")
	}
	r.state.round.IncrementBy(2)
	return output, nil
}
