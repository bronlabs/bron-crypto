package ot_test

import (
	"testing"

	"github.com/bronlabs/bron-crypto/pkg/ot"
)

// BenchmarkHash measures the hash in the two patterns of the extensions: one
// hash per tweak (the receiver) and HashPair (the sender, on q_j and q_j ⊕ Δ).
func BenchmarkHash(b *testing.B) {
	rows, delta := benchBlocks()
	var instance ot.Block
	copy(instance[:], delta[:])
	h := ot.NewTCCRHash(&instance)

	b.Run("Hash", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			for j := range rows {
				h.Hash(&rows[j], &rows[j], uint64(j))
			}
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/benchRows, "ns/hash")
	})
	b.Run("HashPair", func(b *testing.B) {
		b.ReportAllocs()
		pairs := make([][2]ot.Block, len(rows))
		for j := range rows {
			pairs[j][0] = rows[j]
			pairs[j][1].Xor(&rows[j], &delta)
		}
		b.ResetTimer()
		for range b.N {
			for j := range pairs {
				h.HashPair(&pairs[j], &pairs[j], uint64(j))
			}
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/benchRows/2, "ns/hash")
	})
}
