package rvole_bbot

import (
	"io"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/mpc/rvole"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// Round1 executes protocol round 1.
func (alice *Alice[G, S]) Round1() (r1Out *Round1P2P[G, S], err error) {
	if alice.round != 1 {
		return nil, ErrValidation.WithMessage("invalid round")
	}

	otR1Out, err := alice.sender.Round1()
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("failed to call OT round 1")
	}

	alice.round += 2
	return &Round1P2P[G, S]{
		OtR1: otR1Out,
	}, nil
}

// Round2 executes protocol round 2.
func (bob *Bob[G, S]) Round2(r1Out *Round1P2P[G, S]) (r2Out *Round2P2P[G, S], b S, err error) {
	var nilSE S
	if bob.round != 2 {
		return nil, nilSE, ErrValidation.WithMessage("invalid round")
	}
	if err := r1Out.Validate(bob, bob.copartyID); err != nil {
		return nil, nilSE, errs.Wrap(err).WithMessage("invalid message")
	}

	beta := make(ot.Choices, bob.xi/8)
	if _, err := io.ReadFull(bob.prng, beta); err != nil {
		return nil, nilSE, errs.Wrap(err).WithMessage("cannot sample choices")
	}

	// The two base-OT messages are independent of each other, so Bob sends
	// his and completes his side on Alice's in the same round.
	otR2Out, err := bob.receiver.Round1(beta)
	if err != nil {
		return nil, nilSE, errs.Wrap(err).WithMessage("cannot run round 1 of receiver")
	}
	receiverOutput, err := bob.receiver.Round2(r1Out.OtR1)
	if err != nil {
		return nil, nilSE, errs.Wrap(err).WithMessage("cannot run round 2 of receiver")
	}
	if receiverOutput.L() != bob.xi {
		return nil, nilSE, ErrValidation.WithMessage("OT receiver output xi mismatch: got %d, expected %d", receiverOutput.L(), bob.xi)
	}
	bob.beta = receiverOutput.Choices()
	bob.gamma = make([][]S, bob.xi)
	sessionID := bob.ctx.SessionID()
	for j, key := range receiverOutput.Messages() {
		// The whole row γ_j comes from the one key OT j delivered.
		bob.gamma[j], err = rvole.ExpandRow(bob.suite.field, sessionID[:], key[:], bob.suite.l+bob.rho)
		if err != nil {
			return nil, nilSE, errs.Wrap(err).WithMessage("cannot expand row %d", j)
		}
	}

	b = bob.suite.field.Zero()
	for j := range bob.xi {
		betaJ := bob.suite.field.Zero()
		ci := (bob.beta[j/8] >> (j % 8)) & 0b1
		if ci != 0 {
			betaJ = bob.suite.field.One()
		}
		b = b.Add(betaJ.Mul(bob.g[j]))
	}

	bob.round += 2
	return &Round2P2P[G, S]{
		OtR2: otR2Out,
	}, b, nil
}

// Round3 executes protocol round 3.
func (alice *Alice[G, S]) Round3(r2Out *Round2P2P[G, S], a []S) (r3Out *Round3P2P[G, S], c []S, err error) {
	if alice.round != 3 {
		return nil, nil, ErrValidation.WithMessage("invalid round")
	}
	if err := r2Out.Validate(alice, alice.copartyID); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid message")
	}
	if err := alice.validateInput(a); err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("invalid input")
	}

	senderOutput, err := alice.sender.Round2(r2Out.OtR2)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot run round 2 of sender")
	}
	if senderOutput.L() != alice.xi {
		return nil, nil, ErrValidation.WithMessage("OT sender output xi mismatch: got %d, expected %d", senderOutput.L(), alice.xi)
	}
	alice.alpha = make([][2][]S, alice.xi)
	sessionID := alice.ctx.SessionID()
	for j, keys := range senderOutput.Messages() {
		// Both rows α_j^0, α_j^1 come from the two keys of OT j.
		for c := range 2 {
			alice.alpha[j][c], err = rvole.ExpandRow(alice.suite.field, sessionID[:], keys[c][:], alice.suite.l+alice.rho)
			if err != nil {
				return nil, nil, errs.Wrap(err).WithMessage("cannot expand row %d, branch %d", j, c)
			}
		}
	}

	c = make([]S, alice.suite.l)
	for i := range alice.suite.l {
		c[i] = alice.suite.field.Zero()
		for j := range alice.xi {
			c[i] = c[i].Sub(alice.g[j].Mul(alice.alpha[j][0][i]))
		}
	}

	aHat := make([]S, alice.rho)
	for i := range alice.rho {
		aHat[i], err = alice.suite.field.Random(alice.prng)
		if err != nil {
			return nil, nil, errs.Wrap(err).WithMessage("cannot get random scalar")
		}
	}

	aTilde := make([][]S, alice.xi)
	for j := range alice.xi {
		aTilde[j] = make([]S, alice.suite.l+alice.rho)
		for i := range alice.suite.l {
			aTilde[j][i] = alice.alpha[j][0][i].Sub(alice.alpha[j][1][i]).Add(a[i])
		}
		for k := range alice.rho {
			aTilde[j][alice.suite.l+k] = alice.alpha[j][0][alice.suite.l+k].Sub(alice.alpha[j][1][alice.suite.l+k]).Add(aHat[k])
		}
	}

	theta, err := alice.roTheta(aTilde)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot get theta")
	}

	eta := make([]S, alice.rho)
	for k := range alice.rho {
		eta[k] = aHat[k]
		for i := range alice.suite.l {
			eta[k] = eta[k].Add(theta[i][k].Mul(a[i]))
		}
	}

	muBold := make([][]S, alice.xi)
	for j := range alice.xi {
		muBold[j] = make([]S, alice.rho)
		for k := range alice.rho {
			muBold[j][k] = alice.alpha[j][0][alice.suite.l+k]
			for i := range alice.suite.l {
				muBold[j][k] = muBold[j][k].Add(theta[i][k].Mul(alice.alpha[j][0][i]))
			}
		}
	}

	mu, err := alice.roMu(muBold)
	if err != nil {
		return nil, nil, errs.Wrap(err).WithMessage("cannot get mu")
	}

	r3Out = &Round3P2P[G, S]{
		ATilde: aTilde,
		Eta:    eta,
		Mu:     mu,
	}
	alice.round += 2
	return r3Out, c, nil
}

// Round4 executes protocol round 4.
func (bob *Bob[G, S]) Round4(r3Out *Round3P2P[G, S]) (d []S, err error) {
	if bob.round != 4 {
		return nil, ErrValidation.WithMessage("invalid round")
	}
	if err := r3Out.Validate(bob, bob.copartyID); err != nil {
		return nil, errs.Wrap(err).WithMessage("invalid message")
	}

	theta, err := bob.roTheta(r3Out.ATilde)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot get theta")
	}

	dDot := make([][]S, bob.xi)
	for j := range bob.xi {
		dDot[j] = make([]S, bob.suite.l)
		betaJ := bob.suite.field.Zero()
		ci := (bob.beta[j/8] >> (j % 8)) & 0b1
		if ci != 0 {
			betaJ = bob.suite.field.One()
		}
		for i := range bob.suite.l {
			dDot[j][i] = bob.gamma[j][i].Add(betaJ.Mul(r3Out.ATilde[j][i]))
		}
	}

	dHat := make([][]S, bob.xi)
	for j := range bob.xi {
		dHat[j] = make([]S, bob.rho)
		betaJ := bob.suite.field.Zero()
		ci := (bob.beta[j/8] >> (j % 8)) & 0b1
		if ci != 0 {
			betaJ = bob.suite.field.One()
		}
		for k := range bob.rho {
			dHat[j][k] = bob.gamma[j][bob.suite.l+k].Add(betaJ.Mul(r3Out.ATilde[j][bob.suite.l+k]))
		}
	}

	muPrimeBold := make([][]S, bob.xi)
	for j := range bob.xi {
		muPrimeBold[j] = make([]S, bob.rho)
		betaJ := bob.suite.field.Zero()
		ci := (bob.beta[j/8] >> (j % 8)) & 0b1
		if ci != 0 {
			betaJ = bob.suite.field.One()
		}
		for k := range bob.rho {
			muPrimeBold[j][k] = dHat[j][k].Sub(betaJ.Mul(r3Out.Eta[k]))
			for i := range bob.suite.l {
				muPrimeBold[j][k] = muPrimeBold[j][k].Add(theta[i][k].Mul(dDot[j][i]))
			}
		}
	}

	mu, err := bob.roMu(muPrimeBold)
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot get mu")
	}
	// A mismatch is an identifiable abort attributed to Alice, the only party
	// who could have sent an inconsistent message.
	_, isEq, _ := ct.CompareBytes(r3Out.Mu, mu)
	if isEq != ct.True {
		return nil, base.ErrAbort.WithTag(base.IdentifiableAbortPartyIDTag, bob.copartyID).WithMessage("consistency check failed")
	}

	d = make([]S, bob.suite.l)
	for i := range bob.suite.l {
		d[i] = bob.suite.field.Zero()
		for j := range bob.xi {
			d[i] = d[i].Add(bob.g[j].Mul(dDot[j][i]))
		}
	}

	bob.round += 2
	return d, nil
}

func (p *participant[G, S]) roTheta(aTilde [][]S) (theta [][]S, err error) {
	for _, aTildeJ := range aTilde {
		for _, aj := range aTildeJ {
			p.ctx.Transcript().AppendBytes(aTildeLabel, aj.Bytes())
		}
	}

	theta = make([][]S, p.suite.l)
	for i := range theta {
		theta[i] = make([]S, p.rho)
		for j := range theta[i] {
			thetaBytes, err := p.ctx.Transcript().ExtractBytes(thetaLabel, uint(p.suite.field.WideElementSize()))
			if err != nil {
				return nil, errs.Wrap(err).WithMessage("cannot extract theta")
			}
			theta[i][j], err = p.suite.field.FromWideBytes(thetaBytes)
			if err != nil {
				return nil, errs.Wrap(err).WithMessage("cannot set theta")
			}
		}
	}

	return theta, nil
}

func (p *participant[G, S]) roMu(muBold [][]S) (mu []byte, err error) {
	for _, muJ := range muBold {
		for _, e := range muJ {
			p.ctx.Transcript().AppendBytes(muVectorLabel, e.Bytes())
		}
	}
	mu, err = p.ctx.Transcript().ExtractBytes(muLabel, uint(base.CollisionResistanceBytesCeil))
	if err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot extract mu")
	}
	return mu, nil
}
