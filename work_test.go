package main

import (
	"encoding/hex"
	"testing"
)

// The hash Say finds work for (its network/relay has the same vector).
func TestWorkVector(t *testing.T) {
	h := workHash("200:1::1", "wake", 29000000, 12345)
	if got := hex.EncodeToString(h[:]); got != workVector {
		t.Fatal(got)
	}
}

const workVector = "d05bf7151c543d6bca35aa12489ac281fe59427be1d0f9d74578e3bab78099f4"
