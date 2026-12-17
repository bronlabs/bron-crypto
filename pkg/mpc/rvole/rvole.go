package rvole

import (
	"crypto/sha3"
	"encoding/binary"
	"io"
	"slices"

	"github.com/bronlabs/errs-go/errs"

	"github.com/bronlabs/bron-crypto/pkg/base"
	"github.com/bronlabs/bron-crypto/pkg/base/algebra"
	"github.com/bronlabs/bron-crypto/pkg/base/utils/mathutils"
	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
	"github.com/bronlabs/bron-crypto/pkg/transcripts/hagrid"
)

const (
	// OTGranularity is the unit ξ is rounded up to: the SoftSpokenOT extension
	// produces OTs in multiples of κ = 128.
	OTGranularity = base.ComputationalSecurityBits

	// seedAdaptiveOverhead is the number of OTs added on top of DKLs23's
	// κ + 2s. The gadget g is public before the OTs run, so a corrupt Alice can
	// fix bits of Bob's choice vector β as a function of g through selective
	// failure on the consistency check; DKLs23 applied the leftover hash lemma
	// as if β were fixed independently of g. DoernerRoy26 (eprint 2026/654,
	// Section 1.4, Table 1.5, "best" row at s = 80) give the extra source bits
	// that keep the extractor error ε_c of ⟨g, β⟩ with c fixed bits at
	// ε_c · 2^-c ≤ 2^-s for every 0 ≤ c ≤ s, each fixed bit costing the
	// adversary an abort with probability 1/2. The s = 80 "best" row of the
	// table lists eight field sizes, 32, 64, 128, 192, 256, 384, 512 and 1024
	// bits, with overheads 98, 93, 79, 60, 38, 11, 14 and 26; the value here
	// is the maximum over the sizes of at least 128 bits, so the bound is
	// proven for exactly those six sizes (38 would do for 256-bit fields), and
	// the 32- and 64-bit rows, which need more, are no field this library
	// uses. The overhead is not monotone in the field size, so for any other
	// size the figure is an extrapolation, not a cited bound; the rounding
	// slack of OTCount covers the plausible cases (768 OTs for 521-bit fields
	// against an interpolated 695 to 707) but a new field size deserves a look
	// at the table.
	seedAdaptiveOverhead = 79

	expandLabel           = "BRON_CRYPTO-RVOLE-EXPAND-"
	gadgetTranscriptLabel = "BRON_CRYPTO-RVOLE-GADGET-TRANSCRIPT-"
	gadgetSeedLabel       = "BRON_CRYPTO-RVOLE-GADGET-SEED-"
	gadgetLabel           = "BRON_CRYPTO-RVOLE-GADGET-"
)

// seedAdaptiveOverhead is read off the s = 80 row of DoernerRoy26's table;
// this fails to compile if the library's statistical parameter moves.
var _ = ([1]struct{}{})[80-base.StatisticalSecurityBits]

// OTCount returns the number of random OTs ξ of one rVOLE over a field of
// fieldBits bits: DKLs23's κ + 2s raised by DoernerRoy26's seed-adaptive
// overhead and rounded up to a multiple of OTGranularity. For 256-bit fields
// at s = 80 this is 512, above the 454 DoernerRoy26 recommend; see
// seedAdaptiveOverhead for which field sizes the bound is proven for.
func OTCount(fieldBits int) int {
	return mathutils.CeilDiv(fieldBits+2*base.StatisticalSecurityBits+seedAdaptiveOverhead, OTGranularity) * OTGranularity
}

// ExpandRow stretches the output key of one random OT into n field elements,
// the row of the rVOLE that OT governs. All n elements derive from the one
// key, so a single choice bit selects the whole row by construction, which is
// the F_EOTE(Z_q^{ℓ+ρ}, ξ) model the DKLs23 proof assumes. cSHAKE256 with
// expandLabel ‖ sessionID as customisation absorbs the key and squeezes n wide
// encodings, each reduced into the field without bias; the expansion is a PRG
// when cSHAKE256 is modelled as a random oracle. The key must be uniform, at
// least κ bits long and secret to the party that did not receive it.
//
// sessionID makes the expansion local to one session. From ã, his own row and
// a_i·G, which DKLs23 signing makes public (a is Alice's nonce and key share),
// Bob can compute α_{j,i}·G for the row he did not receive, which tests a
// guess of that row's κ-bit key; without the session identifier one guess
// would be tested against the rows of every session at once. Within a session
// the OTs of both instantiations already separate keys by row and branch, so
// the expansion is not separated further: one guess is still tested against
// every row of that session, which costs log ξ bits of the key.
func ExpandRow[S algebra.PrimeFieldElement[S]](field algebra.PrimeField[S], sessionID, key []byte, n int) ([]S, error) {
	if field == nil {
		return nil, ErrInvalidArgument.WithMessage("field must not be nil")
	}
	if len(sessionID) == 0 {
		return nil, ErrInvalidArgument.WithMessage("session identifier must not be empty")
	}
	if len(key) < base.ComputationalSecurityBytesCeil {
		return nil, ErrInvalidArgument.WithMessage("key holds %d bytes, need at least %d", len(key), base.ComputationalSecurityBytesCeil)
	}
	if n <= 0 {
		return nil, ErrInvalidArgument.WithMessage("row length must be positive, got %d", n)
	}

	// cSHAKE encodes the customisation with its length, so the session
	// identifier and the key cannot run into each other.
	xof := sha3.NewCSHAKE256(nil, slices.Concat([]byte(expandLabel), sessionID))
	if _, err := xof.Write(key); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot absorb the key")
	}
	wide := field.WideElementSize()
	buf := make([]byte, n*wide)
	if _, err := io.ReadFull(xof, buf); err != nil {
		return nil, errs.Wrap(err).WithMessage("cannot squeeze the expansion")
	}

	row := make([]S, n)
	for i := range n {
		var err error
		row[i], err = field.FromWideBytes(buf[i*wide : (i+1)*wide])
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot reduce element %d into the field", i)
		}
	}
	return row, nil
}

// DeriveGadget derives the gadget vector g ∈ Z_q^ξ of one rVOLE from the
// session identifier, the two parties in their roles and the parameters ℓ, ξ
// alone: the common reference string of DKLs23 Protocol 5.2 (footnote a),
// g = RO(sid) in Asharov26's Variant III (Theorem B.17). It is computed on a
// standalone transcript, so it is fixed before any message is exchanged and
// does not depend on whatever else ran on the session; a g that a party could
// grind through its messages would put a corrupt Alice in the stronger game
// of Asharov26's Variant II, which the OTCount bound does not cover.
func DeriveGadget[S algebra.PrimeFieldElement[S]](field algebra.PrimeField[S], sessionID []byte, aliceID, bobID sharing.ID, l, xi int) ([]S, error) {
	if field == nil {
		return nil, ErrInvalidArgument.WithMessage("field must not be nil")
	}
	if len(sessionID) == 0 {
		return nil, ErrInvalidArgument.WithMessage("session identifier must not be empty")
	}
	if l <= 0 || xi <= 0 {
		return nil, ErrInvalidArgument.WithMessage("l and xi must be positive, got %d and %d", l, xi)
	}

	transcript := hagrid.NewTranscript(gadgetTranscriptLabel)
	transcript.AppendBytes(gadgetSeedLabel,
		sessionID,
		binary.LittleEndian.AppendUint64(nil, uint64(aliceID)),
		binary.LittleEndian.AppendUint64(nil, uint64(bobID)),
		binary.LittleEndian.AppendUint64(nil, uint64(l)),
		binary.LittleEndian.AppendUint64(nil, uint64(xi)),
	)

	g := make([]S, xi)
	for j := range g {
		raw, err := transcript.ExtractBytes(gadgetLabel, uint(field.WideElementSize()))
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot extract gadget element %d", j)
		}
		g[j], err = field.FromWideBytes(raw)
		if err != nil {
			return nil, errs.Wrap(err).WithMessage("cannot reduce gadget element %d", j)
		}
	}
	return g, nil
}
