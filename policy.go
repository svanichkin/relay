package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"net"
	"time"
)

// Only the phone enrolls writers or changes its push token.
type wakePolicy struct {
	Revision    int64 `json:"revision,omitempty"`
	Public      bool
	Allow, Deny map[string]bool
	Delegates   map[string]bool   `json:"writers,omitempty"`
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

func (m message) validPolicy(caller, to string) bool {
	p := m.Policy
	if p == nil || p.Revision <= 0 || p.Revision > timeNow().Add(5*time.Minute).UnixMilli() || len(p.Delegates) != 0 || !validTags(p.Allow, 4096) || !validTags(p.Deny, 4096) {
		return false
	}
	pub, err := base64.RawURLEncoding.DecodeString(m.Signer)
	if err != nil || len(pub) != ed25519.PublicKeySize || net.IP(address.AddrForKey(pub)[:]).String() != caller {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(m.Signature)
	return err == nil && ed25519.Verify(pub, p.signingBytes(to), sig)
}
func (p *wakePolicy) signingBytes(to string) []byte {
	b, _ := json.Marshal(p)
	return append([]byte("say wake policy 1\n"+to+"\n"), b...)
}
