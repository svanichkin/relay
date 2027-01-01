package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"
)

// Legacy registrations have no policy. For upgraded receivers, an
// unrecognized caller in contacts mode must sign this exact wake request.
type wakePolicy struct {
	Public      bool
	Allow, Deny map[string]bool
	Keys        map[string]int64
}

func (p *wakePolicy) allows(caller, to string, m message, now time.Time) bool {
	if p == nil {
		return true
	}
	h := sha256.Sum256([]byte("say wake host 1\n" + to + "\n" + caller))
	id := base64.RawURLEncoding.EncodeToString(h[:16])
	if p.Deny[id] {
		return false
	}
	if p.Allow[id] || p.Public && m.WakeKey == "" && m.Signature == "" {
		return true
	}
	end, ok := p.Keys[m.WakeKey]
	if !ok || end != 0 && end <= now.Unix() {
		return false
	}
	key, err := base64.RawURLEncoding.DecodeString(m.WakeKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	body := fmt.Appendf(nil, "say wake request 1\n%s\n%s\n%d\n%d\n%s", caller, to, m.Minute, m.Nonce, m.Data)
	return ed25519.Verify(key, body, sig)
}
