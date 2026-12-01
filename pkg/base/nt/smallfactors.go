package nt

import (
	"sync"

	"github.com/bronlabs/bron-crypto/pkg/base/nt/num"
)

// primeBatch is a set of small primes together with their product, which
// fits in 56 bits so that the byte-wise remainder loop in HasPrimeFactorBelow
// never overflows a uint64.
type primeBatch struct {
	product uint64
	primes  []uint64
}

const primeBatchBits = 56

var (
	primeBatchesMu      sync.Mutex
	primeBatchesByBound = map[uint32][]primeBatch{}
)

// primeBatchesBelow returns the primes below bound, sieved once per bound,
// grouped into batches whose products stay below 2^primeBatchBits. One pass
// over a modulus per batch replaces one pass per prime.
func primeBatchesBelow(bound uint32) []primeBatch {
	primeBatchesMu.Lock()
	defer primeBatchesMu.Unlock()
	if batches, ok := primeBatchesByBound[bound]; ok {
		return batches
	}
	composite := make([]bool, bound)
	batches := make([]primeBatch, 0, bound/32+1)
	current := primeBatch{product: 1, primes: nil}
	for p := uint64(2); p < uint64(bound); p++ {
		if composite[p] {
			continue
		}
		for q := p * p; q < uint64(bound); q += p {
			composite[q] = true
		}
		// product·p ≥ 2^primeBatchBits, tested without overflowing uint64.
		if current.product > ((1<<primeBatchBits)-1)/p {
			batches = append(batches, current)
			current = primeBatch{product: 1, primes: nil}
		}
		current.product *= p
		current.primes = append(current.primes, p)
	}
	batches = append(batches, current)
	primeBatchesByBound[bound] = batches
	return batches
}

// HasPrimeFactorBelow reports whether some prime below bound divides n, by
// trial division. The primes below bound are sieved on first use and cached,
// and the sieve allocates bound bytes, so bound is meant to be small (2^16
// for the proofs that use it). The running time depends on n, which must be
// public.
func HasPrimeFactorBelow(n *num.NatPlus, bound uint32) bool {
	bigEndian := n.BytesBE()
	for _, batch := range primeBatchesBelow(bound) {
		remainder := uint64(0)
		for _, b := range bigEndian {
			remainder = (remainder<<8 | uint64(b)) % batch.product
		}
		for _, p := range batch.primes {
			if remainder%p == 0 {
				return true
			}
		}
	}
	return false
}
