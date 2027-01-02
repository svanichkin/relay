package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record is where a device's pushes go: its platform and push token, kept
// under its Yggdrasil address (the address the registration came from).
type Record struct {
	Writer   string      `json:"writer,omitempty"`
	Policy   *wakePolicy `json:"policy,omitempty"`
	Platform string      `json:"platform"` // "apns" or "fcm"
	Token    string      `json:"token"`
	Sandbox  bool        `json:"sandbox,omitempty"` // APNs' development server
	Updated  time.Time   `json:"updated"`
}

// Store is the registrations, kept in a file of the data folder (the one
// Flux keeps in step on the standby copies). No address is kept, in the
// file or in memory: a record's name is sha256("id|" address), its content
// sealed (AES-GCM) with sha256("key|" address). The relay learns an address
// from an ask (register, wake) and finds its record then; the file
// alone, or the folder with the seed and relay.kv, tells nothing of who is
// registered or of their tokens, and an address known is needed to read
// its one record.
//
// One device, one record: a phone whose address changed (its keys made
// anew) registers its token again from the new one, and the record of the
// old address goes. For that tokens.json keeps, by sha256("tok|" platform
// "|" token), the name of the record holding the token and when it was
// registered: no address and no token in it either. A record from before
// it is filed there when its address is next asked about; of two with one
// token the later registered stays.
type Store struct {
	mu     sync.Mutex
	path   string
	recs   map[string]string // name (hex) → sealed record (base64)
	tokens map[string]held   // token's name (hex) → the record holding it
}

// held is the record a token is in: its name, when it was registered.
type held struct {
	Name    string    `json:"n"`
	Updated time.Time `json:"u"`
}

// OpenStore reads dir/devices.json (none yet: empty). A file of the old
// form (records under open addresses) is sealed and written again.
func OpenStore(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "devices.json"), recs: map[string]string{}, tokens: map[string]held{}}
	if b, err := os.ReadFile(s.tokensPath()); err == nil {
		_ = json.Unmarshal(b, &s.tokens) // a broken index: filed again as addresses are asked about
		if s.tokens == nil {
			s.tokens = map[string]held{}
		}
	}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	old := false
	for k, v := range raw {
		var sealed string
		if json.Unmarshal(v, &sealed) == nil {
			s.recs[k] = sealed
			continue
		}
		var r Record
		if err := json.Unmarshal(v, &r); err != nil {
			return nil, err
		}
		s.recs[recName(k)] = seal(k, r)
		old = true
	}
	if old {
		return s, s.saveLocked()
	}
	return s, nil
}

// spell is addr in one spelling (an IP's), so each address has one name.
func spell(addr string) string {
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return addr
}

// recName is the name addr's record is kept under.
func recName(addr string) string {
	h := sha256.Sum256([]byte("id|" + spell(addr)))
	return hex.EncodeToString(h[:])
}

func recAEAD(addr string) cipher.AEAD {
	k := sha256.Sum256([]byte("key|" + spell(addr)))
	b, _ := aes.NewCipher(k[:])
	g, _ := cipher.NewGCM(b)
	return g
}

// seal is r sealed for addr: nonce, then the sealed JSON; the name is the
// additional data, so a record cannot be moved under another one.
func seal(addr string, r Record) string {
	p, _ := json.Marshal(r) // a Record always marshals
	g := recAEAD(addr)
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce) // it never fails (Go 1.24: it crashes the program instead)
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, p, []byte(recName(addr))))
}

func open(addr, sealed string) (Record, bool) {
	b, err := base64.StdEncoding.DecodeString(sealed)
	g := recAEAD(addr)
	if err != nil || len(b) < g.NonceSize() {
		return Record{}, false
	}
	p, err := g.Open(nil, b[:g.NonceSize()], b[g.NonceSize():], []byte(recName(addr)))
	if err != nil {
		return Record{}, false
	}
	var r Record
	return r, json.Unmarshal(p, &r) == nil
}

func (s *Store) tokensPath() string { return filepath.Join(filepath.Dir(s.path), "tokens.json") }

// tokName is the name a token is filed under.
func tokName(r Record) string {
	h := sha256.Sum256([]byte("tok|" + r.Platform + "|" + r.Token))
	return hex.EncodeToString(h[:])
}

// Get is addr's record. Its token held by a record registered later (the
// device's address since), it is gone; not filed yet, it is filed now.
func (s *Store) Get(addr string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := recName(addr)
	sealed, ok := s.recs[n]
	if !ok {
		return Record{}, false
	}
	r, ok := open(addr, sealed)
	if !ok {
		return Record{}, false
	}
	k := tokName(r)
	switch h, has := s.tokens[k]; {
	case has && h.Name == n:
		return r, true
	case has && h.Updated.After(r.Updated):
		delete(s.recs, n)
		_ = s.saveLocked()
		return Record{}, false
	case has:
		delete(s.recs, h.Name)
	}
	s.tokens[k] = held{n, r.Updated}
	_ = s.saveLocked()
	return r, true
}

// Put keeps addr's record; another holding its token goes (the device's
// address before).
func (s *Store) Put(addr string, r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := recName(addr)
	// A late registration can refresh delivery information without
	// undoing a newer policy. Removing its signer invalidates that policy.
	if old, ok := open(addr, s.recs[n]); ok && old.Policy != nil && r.Policy != nil && old.Policy.Revision > r.Policy.Revision && (old.Writer == "" || r.Policy.Delegates[old.Writer]) {
		old.Policy.Delegates = r.Policy.Delegates
		r.Policy, r.Writer = old.Policy, old.Writer
	}
	sealed := seal(addr, r)
	s.unfileLocked(addr, n)
	k := tokName(r)
	if h, ok := s.tokens[k]; ok && h.Name != n {
		delete(s.recs, h.Name)
	}
	s.recs[n] = sealed
	s.tokens[k] = held{n, r.Updated}
	return s.saveLocked()
}

// Delete forgets addr (the device unregistered, or its token is dead).
func (s *Store) Delete(addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := recName(addr)
	if _, ok := s.recs[n]; !ok {
		return nil
	}
	s.unfileLocked(addr, n)
	delete(s.recs, n)
	return s.saveLocked()
}

// unfileLocked takes addr's token (its record named n) out of the index,
// where it is filed under that record.
func (s *Store) unfileLocked(addr, n string) {
	if r, ok := open(addr, s.recs[n]); ok {
		if k := tokName(r); s.tokens[k].Name == n {
			delete(s.tokens, k)
		}
	}
}

// saveLocked writes the file whole and renames it into place: a copy taken
// over at any moment finds the old file or the new, never half of one.
func (s *Store) saveLocked() error {
	b, _ := json.MarshalIndent(s.recs, "", "  ") // strings always marshal
	if err := writeWhole(s.path, b); err != nil {
		return err
	}
	t, _ := json.MarshalIndent(s.tokens, "", "  ") // nor does the index fail to
	return writeWhole(s.tokensPath(), t)
}

// writeWhole writes b to path whole: into path.tmp, renamed into place.
func writeWhole(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// UpdatePolicy is write-only. Unknown, stale and untrusted updates all
// get the same response so the sender cannot enumerate registrations.
func (s *Store) UpdatePolicy(to, caller string, v *wakePolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := recName(to)
	prev := s.recs[n]
	r, ok := open(to, prev)
	issuer := addressTag(to, caller)
	if !ok || r.Policy == nil || !r.Policy.Delegates[issuer] || r.Policy.Revision >= v.Revision {
		return nil
	}
	next := *v
	next.Delegates = r.Policy.Delegates
	r.Policy, r.Writer = &next, issuer
	s.recs[n] = seal(to, r)
	if err := s.saveLocked(); err != nil {
		s.recs[n] = prev
		return err
	}
	return nil
}
