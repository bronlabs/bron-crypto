package ot

// Choices packs the receiver's choice bits of a batch of L OTs into L/8
// elements: the choice bit of OT i is bit i%8 of element i/8, least-significant
// bit first.
type Choices []byte

// BitLen returns the number of choice bits L.
func (c Choices) BitLen() int {
	return len(c) * 8
}
