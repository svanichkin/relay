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
// Its secrets are files in the data folder, put there by hand (Flux's
// volume browser): an app's environment on Flux is public, its volume is not.
//
//	/data/seed      the Yggdrasil key's seed (relay -genkey makes one)
//	/data/relay.kv  the relay's part of the push keys
//
// Until both are there it waits, saying in its log which files it sees.
// Its settings, from the environment (public):
//
//	APNS_TOPIC   the iOS app's bundle id
//	RELAY_DATA   the data folder (/data)
//	RELAY_PORT   the TCP port on Yggdrasil (7700)
//	RELAY_HTTP   the address of its status page (:8080; "" none): GET /status
//
// Build with -tags purego.
package main

import (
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
)

func main() {
	genkey := flag.Bool("genkey", false, "make a Yggdrasil key for the relay: the seed (for /data/seed) on stdout, its address on stderr")
	flag.Parse()
	if *genkey {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			log.Fatal(err)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		// The seed goes to stdout alone (into /data/seed), the address to stderr.
		fmt.Println(base64.RawURLEncoding.EncodeToString(seed))
		fmt.Fprintln(os.Stderr, "address:", net6(address.AddrForKey(pub)))
		return
	}
	if err := run(); err != nil {
		log.Fatal("[relay] ", err)
	}
}

func net6(a *address.Address) string { return net.IP(a[:]).String() }

func run() error {
	topic := os.Getenv("APNS_TOPIC")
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

	seed, part := waitForKeys(dir, st)
	if part.APNs != nil && topic == "" {
		return errors.New("APNS_TOPIC is needed with an APNs key")
	}
	store, err := OpenStore(dir)
	if err != nil {
		return err
	}

	// The node's config lives beside the data, not in it: the standby
	// copies must not take the primary's peers as theirs.
	cfg := filepath.Join(os.TempDir(), "relay-ygg.json")
	b, _ := json.Marshal(map[string]any{"seed": seed, "peers": []string{}})
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		return err
	}
	node, err := ygg.New(cfg)
	if err != nil {
		return err
	}
	defer node.Close()
	l, err := ygg.ListenTCP(port)
	if err != nil {
		return err
	}
	where := fmt.Sprintf("[%s]:%d", node.Core.Address(), port)
	log.Printf("[relay] on %s", where)
	st.set("running on " + where)

	project := ""
	if part.Google != nil {
		project = part.Google.ProjectID
	}
	pusher := newPusher(topic, project)
	s := &Server{store: store, tokens: newTokens(part, pusher), pusher: pusher, limit: newLimiter()}
	return s.Serve(l)
}

// waitForKeys waits until dir holds seed and relay.kv, and reads them;
// meanwhile it says every keysLog which files it sees (their names only:
// how an upload is checked).
func waitForKeys(dir string, st *status) (string, *keyvault.Party) {
	var last time.Time
	for {
		seed, err1 := os.ReadFile(filepath.Join(dir, "seed"))
		part, err2 := keyvault.Read(filepath.Join(dir, "relay.kv"))
		if err1 == nil && err2 == nil && part.Role == "relay" && strings.TrimSpace(string(seed)) != "" {
			return strings.TrimSpace(string(seed)), part
		}
		if time.Since(last) >= keysLog {
			last = time.Now()
			var names []string
			if es, err := os.ReadDir(dir); err == nil {
				for _, e := range es {
					names = append(names, e.Name())
				}
			}
			why := "waiting for seed and relay.kv in " + dir
			if err2 == nil && part.Role != "relay" {
				why = "relay.kv is not the relay's part (Say's?)"
			}
			log.Printf("[relay] %s; there: %v", why, names)
			st.set(fmt.Sprintf("%s; there: %v", why, names))
		}
		time.Sleep(keysPoll)
	}
}

const (
	keysPoll = 5 * time.Second
	keysLog  = 30 * time.Second
)

// status is what GET /status says: nothing secret.
type status struct {
	mu  sync.Mutex
	now string
}

func (s *status) set(v string) {
	s.mu.Lock()
	s.now = v
	s.mu.Unlock()
}

func (s *status) serve(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		v := s.now
		s.mu.Unlock()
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
