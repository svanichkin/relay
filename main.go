// Command relay wakes Say's phones: a device registers its push token
// under its Yggdrasil address, and a caller asks the relay to wake that
// address; the relay pushes through APNs or FCM. It holds only its part of
// the push keys (keyvault): every provider token is signed together with a
// caller's Say.
//
// It runs on Flux, in the primary/standby mode (containerData g:/data):
// one copy at a time, holding the relay's one Yggdrasil address (the one
// Say knows), its data kept in step on the standby copies.
//
// Its secrets are files in the data folder, never in the environment (an
// app's environment on Flux is public):
//
//	/data/seed      the Yggdrasil key's seed: made by the relay on its first start
//	/data/relay.kv  the relay's part of the push keys: put by an admin over
//	                Yggdrasil (relay -put), from an address in RELAY_ADMIN
//
// Until relay.kv is there it registers devices but wakes none. Its
// settings, from the environment (public):
//
//	APNS_TOPIC   the iOS app's bundle id
//	RELAY_ADMIN  the Yggdrasil addresses that may put relay.kv (comma-separated)
//	RELAY_DATA   the data folder (/data)
//	RELAY_PORT   the TCP port on Yggdrasil (7700)
//	RELAY_HTTP   the address of its status page (:8080; "" none): GET /status
//
// The admin's side, on the admin's machine:
//
//	relay -genkey > admin-seed                      the admin's key; its address (for RELAY_ADMIN) on stderr
//	relay -put relay.kv -to 201:… -key admin-seed   relay.kv to the relay over Yggdrasil
//
// Build with -tags nobignum.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	ygg "github.com/svanichkin/ygg"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/cosign"
)

func main() {
	genkey := flag.Bool("genkey", false, "make a Yggdrasil key: the seed on stdout, its address on stderr")
	put := flag.String("put", "", "send this relay.kv to the relay (with -to and -key)")
	to := flag.String("to", "", "the relay's Yggdrasil address (with -put)")
	key := flag.String("key", "", "the admin's seed file, from -genkey (with -put)")
	port := flag.Int("port", 7700, "the relay's port (with -put)")
	flag.Parse()
	switch {
	case *genkey:
		seed := newSeed()
		fmt.Println(seed)
		fmt.Fprintln(os.Stderr, "address:", seedAddr(seed))
	case *put != "":
		if err := putPart(*put, *to, *key, *port); err != nil {
			log.Fatal("[relay] ", err)
		}
	default:
		if err := run(); err != nil {
			log.Fatal("[relay] ", err)
		}
	}
}

func newSeed() string {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		log.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(seed)
}

// seedAddr is the Yggdrasil address of a seed ("" a bad one).
func seedAddr(seed string) string {
	b, err := base64.RawURLEncoding.DecodeString(seed)
	if err != nil || len(b) != ed25519.SeedSize {
		return ""
	}
	pub := ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey)
	return net.IP(address.AddrForKey(pub)[:]).String()
}

// startNode starts a Yggdrasil node with seed; its config lives in the
// temporary folder, beside the data, not in it: the standby copies must not
// take the primary's peers as theirs.
func startNode(seed, name string) (*ygg.Node, error) {
	cfg := filepath.Join(os.TempDir(), name)
	b, _ := json.Marshal(map[string]any{"seed": seed, "peers": []string{}})
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		return nil, err
	}
	return ygg.New(cfg)
}

func run() error {
	dir := envOr("RELAY_DATA", "/data")
	port, err := strconv.Atoi(envOr("RELAY_PORT", "7700"))
	if err != nil {
		return fmt.Errorf("RELAY_PORT: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st := &status{}
	if addr := envOr("RELAY_HTTP", ":8080"); addr != "" {
		go st.serve(addr)
	}
	seed, err := loadOrMakeSeed(dir)
	if err != nil {
		return err
	}
	store, err := OpenStore(dir)
	if err != nil {
		return err
	}
	s := &Server{store: store, pusher: newPusher(os.Getenv("APNS_TOPIC"), ""), limit: newLimiter(),
		dir: dir, admins: parseAdmins(os.Getenv("RELAY_ADMIN"))}
	keysNow := "waiting for relay.kv (relay -put)"
	if part, err := keyvault.Read(filepath.Join(dir, partName)); err == nil {
		if err := s.install(part); err != nil {
			keysNow = "relay.kv refused: " + err.Error()
		} else {
			keysNow = "keys loaded"
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		keysNow = "relay.kv unreadable: " + err.Error()
	}

	node, err := startNode(seed, "relay-ygg.json")
	if err != nil {
		return err
	}
	defer node.Close()
	l, err := node.ListenTCP(port)
	if err != nil {
		return err
	}
	where := fmt.Sprintf("[%s]:%d", node.Core.Address(), port)
	log.Printf("[relay] on %s; %s; admins %d", where, keysNow, len(s.admins))
	st.set(func() string {
		k := keysNow
		if s.keys.Load() != nil {
			k = "keys loaded"
		}
		return fmt.Sprintf("running on %s; %s; admins: %d", where, k, len(s.admins))
	})
	return s.Serve(l)
}

// loadOrMakeSeed reads dir/seed, or makes one on the first start: the
// relay's address is then for good (the seed is kept in step on the
// standby copies with the rest of the data).
func loadOrMakeSeed(dir string) (string, error) {
	p := filepath.Join(dir, "seed")
	b, err := os.ReadFile(p)
	if err == nil {
		seed := strings.TrimSpace(string(b))
		if seedAddr(seed) == "" {
			return "", errors.New("seed is not a seed")
		}
		return seed, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	seed := newSeed()
	if err := os.WriteFile(p+".tmp", []byte(seed+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return "", err
	}
	log.Printf("[relay] a new seed made: address %s", seedAddr(seed))
	return seed, nil
}

// parseAdmins is RELAY_ADMIN's addresses, in one spelling.
func parseAdmins(v string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
		if ip := net.ParseIP(f); ip != nil {
			m[ip.String()] = true
		}
	}
	return m
}

// putPart sends file (relay.kv) to the relay at to, from the admin's key.
func putPart(file, to, keyFile string, port int) error {
	if net.ParseIP(to) == nil || keyFile == "" {
		return errors.New("-put needs -to <the relay's address> and -key <the admin's seed file>")
	}
	part, err := keyvault.Read(file)
	if err != nil {
		return err
	}
	if part.Role != "relay" {
		return errors.New(file + " is not the relay's part")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	k, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	seed := strings.TrimSpace(string(k))
	if seedAddr(seed) == "" {
		return errors.New(keyFile + " is not a seed")
	}
	fmt.Fprintln(os.Stderr, "from", seedAddr(seed), "— connecting to Yggdrasil…")
	node, err := startNode(seed, fmt.Sprintf("relay-admin-%d.json", os.Getpid()))
	if err != nil {
		return err
	}
	defer node.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var c net.Conn
	for {
		if c, err = node.DialTCP(to, port); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no way to %s: %w", to, err)
		case <-time.After(3 * time.Second):
		}
	}
	x := cosign.NewConn(c)
	defer x.Close()
	m, _ := json.Marshal(message{Op: "put", Name: partName, Data: base64.StdEncoding.EncodeToString(b)})
	if err := x.WriteControl(m); err != nil {
		return err
	}
	a, err := x.ReadControl(ctx)
	if err != nil {
		return err
	}
	var r message
	if err := json.Unmarshal(a, &r); err != nil {
		return err
	}
	if r.Op != "ok" {
		return errors.New("the relay refused: " + r.Error)
	}
	fmt.Fprintln(os.Stderr, "put: the relay took", partName)
	return nil
}

// status is what GET /status says: nothing secret.
type status struct {
	mu  sync.Mutex
	now func() string
}

func (s *status) set(f func() string) {
	s.mu.Lock()
	s.now = f
	s.mu.Unlock()
}

func (s *status) serve(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		f := s.now
		s.mu.Unlock()
		v := "starting"
		if f != nil {
			v = f()
		}
		fmt.Fprintln(w, v)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("[relay] status page: %v", srv.ListenAndServe())
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
