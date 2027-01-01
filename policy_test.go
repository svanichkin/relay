package main

import (
	"testing"
	"time"
)

func TestWakePolicy(t *testing.T) {
	// Same fixed wire vector as the client. No call secret at the relay.
	m := message{Op: "wake", To: "201::1", Minute: 12, Nonce: 34, Data: "note", WakeKey: "8Or5ZPiOuMOOIdaSoR0Xpx1XCWbrSoq_sxq7t7I9DO4", Signature: "RvyOY0hHdhhExJDCKbR8h9Dz3F5W0nS-kOc25dt-ixUGM86-6pb6xRPeGQ56OXQOp1jsb2XD1m6XInKqScvLBQ"}
	p := &wakePolicy{Keys: map[string]int64{m.WakeKey: 800}}
	now := time.Unix(720, 0)
	if !p.allows("200::1", m.To, m, now) {
		t.Fatal("valid proof refused")
	}
	if p.allows("200::1", m.To, m, time.Unix(800, 0)) || p.allows("200::2", m.To, m, now) || p.allows("200::1", "201::2", m, now) {
		t.Fatal("expired or misdirected wake")
	}
	m.Data = "other"
	if p.allows("200::1", m.To, m, now) {
		t.Fatal("modified wake")
	}
	if p.allows("200::1", m.To, message{}, now) {
		t.Fatal("missing proof")
	}
}

func TestBlockedWakeNeverReachesProvider(t *testing.T) {
	addr, say, f, _ := rig(t)
	c := dial(t, addr, say)
	if r := c.ask(message{Op: "register", Platform: "apns", Token: "token", Policy: &wakePolicy{}}); r.Op != "ok" {
		t.Fatal(r.Error)
	}
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "blocked"}); r.Op != "ok" || len(f.apns) != 0 {
		t.Fatal("a blocked wake reached the provider or revealed the phone")
	}
}
