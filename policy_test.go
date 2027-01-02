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

func TestDelegatedRestrictions(t *testing.T) {
	const phone, mac, pc, caller = "201::1", "201::2", "201::3", "201::4"
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store}
	if s.do(nil, phone, message{Op: "register", Platform: "apns", Token: "tok"}) == nil || (Record{}).allows(caller, phone, message{}, time.Now()) {
		t.Fatal("missing policy")
	}
	p := &wakePolicy{Public: true, Delegates: map[string]bool{addressTag(phone, mac): true, addressTag(phone, pc): true}, Owners: map[string]string{"key": addressTag(phone, caller)}, Allow: map[string]bool{addressTag(phone, pc): true}}
	reg := message{Op: "register", Platform: "apns", Token: "tok", Sandbox: true, Policy: p}
	register := func() {
		t.Helper()
		if err := s.do(nil, phone, reg); err != nil {
			t.Fatal(err)
		}
	}
	restrict := func(from string, rev int64, deny bool) {
		t.Helper()
		v := &Restriction{Revision: rev, Deny: map[string]bool{}}
		if deny {
			v.Deny[addressTag(phone, caller)] = true
		}
		if err := s.do(nil, from, message{Op: "restrict", To: phone, Restriction: v, Token: "evil", Policy: &wakePolicy{}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want bool) {
		t.Helper()
		r, ok := s.store.Get(phone)
		if !ok || r.Token != "tok" || !r.Sandbox || r.Platform != "apns" || r.allows(caller, phone, message{}, time.Now()) != want || r.allows(pc, phone, message{WakeKey: "key"}, time.Now()) != want {
			t.Fatalf("expected access %v, got %+v", want, r)
		}
	}
	register()
	restrict(caller, 1, true)
	check(true)
	restrict(mac, 2, true)
	check(false)
	restrict(mac, 1, false)
	check(false)
	register()
	s.store, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(false)
	restrict(pc, 1, true)
	restrict(mac, 3, false)
	check(false)
	restrict(pc, 2, false)
	restrict(mac, 2, true)
	check(true)
	restrict(mac, 4, true)
	delete(p.Delegates, addressTag(phone, mac))
	register()
	restrict(mac, 5, true)
	check(true)
	p.Public = false
	register()
	restrict(pc, 3, false)
	r, _ := s.store.Get(phone)
	if r.allows(caller, phone, message{}, time.Now()) {
		t.Fatal("delegate widened policy")
	}
}
