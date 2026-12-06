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
