package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"net"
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

func TestSignedPolicyDelivery(t *testing.T) {
	const phone, caller = "201::1", "201::4"
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mac := net.IP(address.AddrForKey(pub)[:]).String()
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: store}
	if s.do(nil, phone, message{Op: "register", Platform: "apns", Token: "tok"}) == nil || (*wakePolicy)(nil).allows(caller, phone, message{}, time.Now()) {
		t.Fatal("missing policy")
	}
	tag := addressTag(phone, mac)
	reg := message{Op: "register", Platform: "apns", Token: "tok", Sandbox: true, Policy: &wakePolicy{Public: true, Delegates: map[string]bool{tag: true}, Revision: 1}}
	register := func() {
		t.Helper()
		if err := s.do(nil, phone, reg); err != nil {
			t.Fatal(err)
		}
	}
	signed := func(rev int64, public bool) message {
		v := &wakePolicy{Revision: rev, Public: public}
		return message{Op: "policy", To: phone, Policy: v, Signer: base64.RawURLEncoding.EncodeToString(pub), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, v.signingBytes(phone))), Token: "evil", Platform: "fcm"}
	}
	send := func(m message) {
		t.Helper()
		if e := s.do(nil, mac, m); e != nil {
			t.Fatal(e)
		}
	}
	check := func(want bool) {
		t.Helper()
		r, ok := s.store.Get(phone)
		if !ok || r.Token != reg.Token || !r.Sandbox || r.Platform != "apns" || r.Policy.allows(caller, phone, message{}, time.Now()) != want {
			t.Fatalf("expected access %v", want)
		}
	}
	register()
	check(true)
	if s.do(nil, caller, signed(2, false)) == nil {
		t.Fatal("wrong sender")
	}
	bad := signed(2, false)
	bad.Policy.Public = true
	if s.do(nil, mac, bad) == nil {
		t.Fatal("edited policy")
	}
	bad = signed(2, false)
	bad.To = caller
	if s.do(nil, mac, bad) == nil {
		t.Fatal("wrong phone")
	}
	bad = signed(2, false)
	bad.Policy.Delegates = map[string]bool{tag: true}
	if s.do(nil, mac, bad) == nil {
		t.Fatal("changed writers")
	}
	send(signed(2, false))
	check(false)
	send(signed(1, true))
	check(false)
	reg.Token = "new"
	register()
	s.store, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(false)
	send(signed(3, true))
	check(true)
	send(signed(4, false))
	check(false)
	delete(reg.Policy.Delegates, tag)
	register()
	send(signed(5, false))
	check(true)
}
