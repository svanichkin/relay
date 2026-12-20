package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStoreSealed: the file holds neither the address nor the token, a
// record is found again after a reopen, and an old open file is sealed.
func TestStoreSealed(t *testing.T) {
	dir := t.TempDir()
	const addr, tok = "200:85c0:7981:9ec7:6849:ea5e:72d9:1e10", "c0ffee1234"
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(addr, Record{Platform: "apns", Token: tok, Updated: time.Now()}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "devices.json"))
	for _, v := range []string{addr, "85c0", tok, "apns"} {
		if strings.Contains(string(b), v) {
			t.Fatalf("the file shows %q: %s", v, b)
		}
	}
	s, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := s.Get(addr); !ok || r.Token != tok {
		t.Fatalf("got %v %v", r, ok)
	}
	if _, ok := s.Get("200:1::1"); ok {
		t.Fatal("a record for an address never put")
	}

	old := t.TempDir()
	os.WriteFile(filepath.Join(old, "devices.json"), []byte(`{"`+addr+`":{"platform":"fcm","token":"`+tok+`"}}`), 0o600)
	s, err = OpenStore(old)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(old, "devices.json"))
	if strings.Contains(string(b), tok) || strings.Contains(string(b), addr) {
		t.Fatalf("the old file not sealed: %s", b)
	}
	if r, ok := s.Get(addr); !ok || r.Platform != "fcm" {
		t.Fatalf("old record lost: %v %v", r, ok)
	}
}

// One device, one record: its token registered from a new address takes
// the old one's record away; the index shows no address and no token.
func TestStoreOneRecordPerToken(t *testing.T) {
	dir := t.TempDir()
	const old, now, tok = "200:7a4b::1", "200:1111::2", "c0ffee1234"
	s, _ := OpenStore(dir)
	t0 := time.Now().UTC()
	s.Put(old, Record{Platform: "apns", Token: tok, Updated: t0})
	s.Put(now, Record{Platform: "apns", Token: tok, Updated: t0.Add(time.Hour)})
	if _, ok := s.Get(old); ok {
		t.Fatal("the old address kept")
	}
	if _, ok := s.Get(now); !ok {
		t.Fatal("the new one lost")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "tokens.json"))
	for _, v := range []string{old, now, "7a4b", tok, "apns"} {
		if strings.Contains(string(b), v) {
			t.Fatalf("the index shows %q: %s", v, b)
		}
	}
	// Another token on an address: its old one no longer leads there.
	s.Put(now, Record{Platform: "apns", Token: "beef", Updated: t0.Add(2 * time.Hour)})
	s.Put(old, Record{Platform: "apns", Token: tok, Updated: t0.Add(3 * time.Hour)})
	if _, ok := s.Get(now); !ok {
		t.Fatal("a token given up took the record away")
	}
	// Deleted: its token free.
	s.Delete(old)
	if len(s.tokens) != 1 {
		t.Fatalf("index: %v", s.tokens)
	}
	// Kept after a reopen.
	s, _ = OpenStore(dir)
	if len(s.tokens) != 1 {
		t.Fatalf("index reopened: %v", s.tokens)
	}
}

// Records from before the index: filed as their addresses are asked
// about; of two with one token the later registered stays, whichever is
// asked about first.
func TestStoreFiledLater(t *testing.T) {
	t0 := time.Now().UTC()
	const tok = "c0ffee"
	for _, first := range []string{"200::a", "200::b"} {
		s, _ := OpenStore(t.TempDir())
		s.Put("200::a", Record{Platform: "fcm", Token: tok, Updated: t0})
		s.tokens = map[string]held{} // as before the index
		s.Put("200::b", Record{Platform: "fcm", Token: "other", Updated: t0.Add(time.Hour)})
		s.Put("200::b", Record{Platform: "fcm", Token: tok, Updated: t0.Add(time.Hour)})
		s.tokens = map[string]held{}
		other := map[string]string{"200::a": "200::b", "200::b": "200::a"}[first]
		s.Get(first)
		s.Get(other)
		_, okA := s.Get("200::a")
		_, okB := s.Get("200::b")
		if okA || !okB {
			t.Fatalf("%s first: a %v, b %v", first, okA, okB)
		}
		if _, ok := s.Get("200::b"); !ok || len(s.tokens) != 1 {
			t.Fatalf("filed: %v", s.tokens)
		}
	}
}

// A broken index, or none: read as empty; a record that does not open is
// none; the index not written is an error.
func TestStoreIndexBroken(t *testing.T) {
	for _, junk := range []string{"{", "null"} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "tokens.json"), []byte(junk), 0o600)
		s, err := OpenStore(dir)
		if err != nil || s.tokens == nil || len(s.tokens) != 0 {
			t.Fatalf("%q: %v %v", junk, s.tokens, err)
		}
	}
	dir := t.TempDir()
	s, _ := OpenStore(dir)
	s.recs[recName("200::c")] = "not sealed"
	if _, ok := s.Get("200::c"); ok {
		t.Fatal("a broken record taken")
	}
	os.Mkdir(filepath.Join(dir, "tokens.json"), 0o700)
	if err := s.Put("200::d", Record{Platform: "apns", Token: "t"}); err == nil {
		t.Fatal("the index not written, and no error")
	}
}
