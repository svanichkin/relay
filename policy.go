package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"
)

// Only the receiving device can grant access.
type wakePolicy struct {
	Public      bool
	Allow, Deny map[string]bool
	Delegates   map[string]bool   `json:"delegates,omitempty"`
	Owners      map[string]string `json:"owners,omitempty"`
	Keys        map[string]int64
}

func (p *wakePolicy) allows(caller, to string, m message, now time.Time) bool {
	if p == nil {
		return false
	}
	id := addressTag(to, caller)
	if p.Deny[id] || p.Deny[p.Owners[m.WakeKey]] {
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

type Restriction struct {
	Revision int64           `json:"revision"`
	Deny     map[string]bool `json:"deny"`
}

func addressTag(to, caller string) string {
	h := sha256.Sum256([]byte("say wake host 1\n" + to + "\n" + caller))
	return base64.RawURLEncoding.EncodeToString(h[:16])
}
func validTags(tags map[string]bool, limit int) bool {
	if len(tags) > limit {
		return false
	}
	for k, v := range tags {
		b, err := base64.RawURLEncoding.Strict().DecodeString(k)
		if !v || len(k) != 22 || err != nil || len(b) != 16 {
			return false
		}
	}
	return true
}
func (r Record) allows(caller, to string, m message, now time.Time) bool {
	if !r.Policy.allows(caller, to, m, now) {
		return false
	}
	id, owner := addressTag(to, caller), r.Policy.Owners[m.WakeKey]
	for _, v := range r.Restrictions {
		if v.Deny[id] || v.Deny[owner] {
			return false
		}
	}
	return true
}
