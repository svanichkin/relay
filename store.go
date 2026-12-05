package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record is where a device's pushes go: its platform and push token, kept
// under its Yggdrasil address (the address the registration came from).
type Record struct {
	Platform string    `json:"platform"` // "apns" or "fcm"
	Token    string    `json:"token"`
	Sandbox  bool      `json:"sandbox,omitempty"` // APNs' development server
	Updated  time.Time `json:"updated"`
}

// Store is the registrations, kept in a file of the data folder (the one
// Flux keeps in step on the standby copies).
type Store struct {
	mu   sync.Mutex
	path string
	recs map[string]Record
}

// OpenStore reads dir/devices.json (none yet: empty).
func OpenStore(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "devices.json"), recs: map[string]Record{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.recs)
}

// Get is addr's record.
func (s *Store) Get(addr string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[addr]
	return r, ok
}

// Put keeps addr's record.
func (s *Store) Put(addr string, r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[addr] = r
	return s.saveLocked()
}

// Delete forgets addr (the device unregistered, or its token is dead).
func (s *Store) Delete(addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.recs[addr]; !ok {
		return nil
	}
	delete(s.recs, addr)
	return s.saveLocked()
}

// saveLocked writes the file whole and renames it into place: a copy taken
// over at any moment finds the old file or the new, never half of one.
func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.recs, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
