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
//	RELAY_PORT   the TCP port on Yggdrasil (7777, every Say node's)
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

// sayPort is every Say node's port on Yggdrasil (sayproto's
// docs/protocol.md, «The port»).
const sayPort = 7777

func main() {
	if err := cli(context.Background(), os.Args[1:]); err != nil {
		fatal("[relay] ", err)
	}
}

// fatal ends the program (a test's own).
var fatal = log.Fatal

// cli does what the flags say: -genkey, -put, or the relay itself.
func cli(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	genkey := fs.Bool("genkey", false, "make a Yggdrasil key: the seed on stdout, its address on stderr")
	put := fs.String("put", "", "send this relay.kv to the relay (with -to and -key)")
	to := fs.String("to", "", "the relay's Yggdrasil address (with -put)")
	key := fs.String("key", "", "the admin's seed file, from -genkey (with -put)")
	port := fs.Int("port", sayPort, "the relay's port (with -put)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil // -h: the flags told
		}
		return err
	}
	switch {
	case *genkey:
		seed := newSeed()
		fmt.Println(seed)
		fmt.Fprintln(os.Stderr, "address:", seedAddr(seed))
		return nil
	case *put != "":
		return putPart(*put, *to, *key, *port)
	}
	return run(ctx, &status{})
}

func newSeed() string {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed) // it never fails (Go 1.24: it crashes the program instead)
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
	return newNode(cfg)
}

// newNode starts a Yggdrasil node from its config file (a test's own: nodes
// of the loopback, not the internet's peers).
var newNode = ygg.New

// run is the relay, until ctx ends; st is its status page's.
func run(ctx context.Context, st *status) error {
	dir := envOr("RELAY_DATA", "/data")
	port, err := strconv.Atoi(envOr("RELAY_PORT", strconv.Itoa(sayPort)))
	if err != nil {
		return fmt.Errorf("RELAY_PORT: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	addr, set := os.LookupEnv("RELAY_HTTP") // "" is none
	if !set {
		addr = statusAddr
	}
	if addr != "" {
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
	log.Printf("[relay] on %s; %s; admins %d; build %.7s", where, keysNow, len(s.admins), build)
	st.set(func() string {
		k := keysNow
		if s.keys.Load() != nil {
			k = "keys loaded"
		}
		return fmt.Sprintf("running on %s; %s; admins: %d; build %.7s", where, k, len(s.admins), build)
	})
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	return s.Serve(l) // the listener closed as ctx ended, or the node gone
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
	if err := writeWhole(p, []byte(seed+"\n")); err != nil {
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

// putPart waits putWait at most for the relay, dialling it every putRetry
// (a test's own).
var (
	putWait  = 2 * time.Minute
	putRetry = 3 * time.Second
)

// putPart sends file (relay.kv) to the relay at to, from the admin's key.
func putPart(file, to, keyFile string, port int) error {
	if net.ParseIP(to) == nil || keyFile == "" {
		return errors.New("-put needs -to <the relay's address> and -key <the admin's seed file>")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	part, err := keyvault.Read(file)
	if err != nil {
		return err
	}
	if part.Role != "relay" {
		return errors.New(file + " is not the relay's part")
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
	ctx, cancel := context.WithTimeout(context.Background(), putWait)
	defer cancel()
	var c net.Conn
	for {
		if c, err = node.DialTCP(to, port); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no way to %s: %w", to, err)
		case <-time.After(putRetry):
		}
	}
	x := cosign.NewConn(c)
	defer x.Close()
	m, _ := json.Marshal(message{Op: "put", Name: partName, Data: base64.StdEncoding.EncodeToString(b)})
	x.WriteControl(m) // a line broken: the answer's read fails too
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

// build is the commit the relay was built from (the image's BUILD), shown
// on its status page: which image Flux runs.
var build = "dev"

// statusAddr is the status page's address without RELAY_HTTP (a test's own).
var statusAddr = ":8080"

// text is what the page says now.
func (s *status) text() string {
	s.mu.Lock()
	f := s.now
	s.mu.Unlock()
	if f == nil {
		return "starting"
	}
	return f()
}

// handler answers GET /status.
func (s *status) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, s.text()) })
	return mux
}

func (s *status) serve(addr string) {
	srv := &http.Server{Addr: addr, Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("[relay] status page: %v", srv.ListenAndServe())
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
