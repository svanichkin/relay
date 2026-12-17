package main

import (
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"strconv"
	"time"
)

// Work is what a which or a wake costs its caller, as Reticulum's stamps
// do: a number whose hash with the caller's address, the op and the minute
// begins with workBits zero bits (some million hashes, a fraction of a
// second; one hash to check). A Yggdrasil address costs nothing to make,
// so a limit per address alone stops no one; work per ask does. The
// minute keeps it from being made ahead, the address from being made for
// someone else.
const workBits = 20

// workMinute is a unix time's minute.
func workMinute(t time.Time) int64 { return t.Unix() / 60 }

// workHash is the hash work is found for.
func workHash(caller, op string, minute int64, nonce uint64) [32]byte {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], nonce)
	return sha256.Sum256([]byte(caller + "|" + op + "|" + strconv.FormatInt(minute, 10) + "|" + string(n[:])))
}

func zeroBits(h [32]byte) int {
	z := 0
	for _, b := range h {
		if b != 0 {
			return z + bits.LeadingZeros8(b)
		}
		z += 8
	}
	return z
}

// workOK checks a caller's work for op: made this minute or the one before
// (or the next: the clocks differ).
func workOK(caller, op string, minute int64, nonce uint64, now time.Time) bool {
	m := workMinute(now)
	if minute < m-1 || minute > m+1 {
		return false
	}
	return zeroBits(workHash(caller, op, minute, nonce)) >= workBits
}

// makeWork finds the work for op (what Say does; here for the tests),
// from a random number on, as Say: each work is taken once (limits.go).
func makeWork(caller, op string, now time.Time, need int) (int64, uint64) {
	m := workMinute(now)
	for n := rand.Uint64(); ; n++ {
		if zeroBits(workHash(caller, op, m, n)) >= need {
			return m, n
		}
	}
}
