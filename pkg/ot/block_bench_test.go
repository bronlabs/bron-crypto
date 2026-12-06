package ot_test

import (
	"testing"

	"github.com/bronlabs/bron-crypto/pkg/base/ct"
	"github.com/bronlabs/bron-crypto/pkg/ot"
)

const benchRows = 4096

func benchBlocks() ([]ot.Block, ot.Block) {
	rows := make([]ot.Block, benchRows)
	for i := range rows {
		for j := range rows[i] {
			rows[i][j] = byte(i*31 + j*7)
		}
	}
	var delta ot.Block
	for j := range delta {
		delta[j] = byte(0xA5 ^ j)
	}
	return rows, delta
}

// BenchmarkBlock measures the per-block cost of each operation over a batch
// of rows, which is how the extensions use them.
func BenchmarkBlock(b *testing.B) {
	rows, delta := benchBlocks()
	perBlock := func(b *testing.B) {
		b.Helper()
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/benchRows, "ns/block")
	}

	b.Run("Xor", func(b *testing.B) {
		for range b.N {
			for j := range rows {
				rows[j].Xor(&rows[j], &delta)
			}
		}
		perBlock(b)
	})
	b.Run("AndBit", func(b *testing.B) {
		for i := range b.N {
			bit := ct.Choice(i & 1)
			for j := range rows {
				rows[j].AndBit(&rows[j], bit)
			}
		}
		perBlock(b)
	})
	b.Run("Select", func(b *testing.B) {
		for i := range b.N {
			choice := ct.Choice(i & 1)
			for j := range rows {
				rows[j].Select(choice, &rows[j], &delta)
			}
		}
		perBlock(b)
	})
	b.Run("Equal", func(b *testing.B) {
		var acc ct.Bool
		for range b.N {
			for j := range rows {
				acc ^= rows[j].Equal(&delta)
			}
		}
		perBlock(b)
		_ = acc
	})
}
