package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/cosign"
)

// The relay's protocol: JSON messages of the parties' own (cosign's
// control frames) on a TCP stream over Yggdrasil, the caller's address
// being the stream's (Yggdrasil proves it: it is the caller's key's).
//
//	→ {"op":"register","platform":"apns"|"fcm","token":"…","sandbox":false}
//	→ {"op":"unregister"}
//	→ {"op":"wake","to":"200:…","data":"…"}  data: opaque, ≤ maxData
//	→ {"op":"which","addrs":["200:…",…]}  ≤ maxWhich; ← {"op":"ok","addrs":[the registered ones]}
//
// which and wake carry work (work.go: "minute", "nonce").
//
//	→ {"op":"put","name":"relay.kv","data":"<base64>"}  admins only (RELAY_ADMIN)
//	← {"op":"ok"} | {"op":"error","error":"…"}
//
// While a wake is answered the relay may ask the caller to sign a provider
// token with it (cosign's "cosign" message); the caller answers those
// before the wake's answer comes.
type message struct {
	Op       string   `json:"op"`
	Platform string   `json:"platform,omitempty"`
	Token    string   `json:"token,omitempty"`
	Sandbox  bool     `json:"sandbox,omitempty"`
	To       string   `json:"to,omitempty"`
	Name     string   `json:"name,omitempty"`
	Addrs    []string `json:"addrs,omitempty"`
	Minute   int64    `json:"minute,omitempty"` // which, wake: the work's (work.go)
	Nonce    uint64   `json:"nonce,omitempty"`
	Data     string   `json:"data,omitempty"`
	Error    string   `json:"error,omitempty"`
}

const (
	maxData     = 2048             // a VoIP push carries 5 KB at most; the caller's sealed note is small
	idle        = 2 * time.Minute  // a connection quiet this long is closed
	pairGap     = 3 * time.Second  // one wake of a device by a caller this often
	callerHour  = 60               // wakes a caller may ask in an hour
	pushTimeout = 20 * time.Second // a wake, its token's making included
	maxPut      = 64 << 10         // relay.kv is some 7 KB
	maxWhich    = 256              // addresses in one which
	whichGap    = 10 * time.Second // one which a caller this often
	partName    = "relay.kv"
)

// Server answers the relay's protocol.
type Server struct {
	store  *Store
	pusher *Pusher // Apple's and Google's servers; the project comes with the keys
	limit  *limiter
	dir    string          // where put writes relay.kv
	admins map[string]bool // the addresses that may put
	keys   atomic.Pointer[keys]
}

// keys is the relay's part in use: none until relay.kv is there.
type keys struct {
	tokens *Tokens
	pusher *Pusher
}

// install puts part to use.
func (s *Server) install(part *keyvault.Party) error {
	if part.Role != "relay" {
		return errors.New("not the relay's part")
	}
	if part.APNs != nil && s.pusher.Topic == "" {
		return errors.New("APNS_TOPIC is needed with an APNs key")
	}
	p := *s.pusher
	if part.Google != nil {
		p.GoogleProj = part.Google.ProjectID
	}
	s.keys.Store(&keys{tokens: newTokens(part, &p), pusher: &p})
	return nil
}

// put takes relay.kv from an admin: checked, written whole into the data
// folder (Flux keeps it in step on the standby copy), put to use.
func (s *Server) put(caller string, m message) error {
	if !s.admins[caller] {
		return errors.New("not an admin")
	}
	if m.Name != partName {
		return errors.New("only " + partName)
	}
	b, err := base64.StdEncoding.DecodeString(m.Data)
	if err != nil || len(b) == 0 || len(b) > maxPut {
		return errors.New("bad file")
	}
	tmp := filepath.Join(s.dir, partName+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	part, err := keyvault.Read(tmp)
	if err == nil {
		err = s.install(part)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, partName)); err != nil {
		return err
	}
	log.Printf("[relay] %s put by %s", partName, caller)
	return nil
}

// Serve answers each connection l accepts.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	caller := addrOf(c.RemoteAddr())
	if caller == "" {
		return
	}
	x := cosign.NewConn(c)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), idle)
		b, err := x.ReadControl(ctx)
		cancel()
		if err != nil {
			return
		}
		var m message
		if err := json.Unmarshal(b, &m); err != nil {
			return
		}
		reply := message{Op: "ok"}
		if (m.Op == "which" || m.Op == "wake") && !workOK(caller, m.Op, m.Minute, m.Nonce, timeNow()) {
			reply = message{Op: "error", Error: "no work"}
		} else if m.Op == "which" {
			addrs, err := s.which(caller, m.Addrs)
			reply.Addrs = addrs
			if err != nil {
				reply = message{Op: "error", Error: err.Error()}
			}
		} else if err := s.do(x, caller, m); err != nil {
			reply = message{Op: "error", Error: err.Error()}
		}
		out, _ := json.Marshal(reply)
		if err := x.WriteControl(out); err != nil {
			return
		}
	}
}

func (s *Server) do(x *cosign.Conn, caller string, m message) error {
	switch m.Op {
	case "register":
		if (m.Platform != "apns" && m.Platform != "fcm") || m.Token == "" || len(m.Token) > 512 {
			return errors.New("bad registration")
		}
		return s.store.Put(caller, Record{Platform: m.Platform, Token: m.Token, Sandbox: m.Sandbox, Updated: time.Now().UTC()})
	case "put":
		return s.put(caller, m)
	case "unregister":
		return s.store.Delete(caller)
	case "wake":
		to := addrOf(&net.TCPAddr{IP: net.ParseIP(m.To)})
		if to == "" || len(m.Data) > maxData {
			return errors.New("bad wake")
		}
		if !s.limit.allow(caller, to, time.Now()) {
			return errors.New("too many wakes")
		}
		rec, ok := s.store.Get(to)
		if !ok {
			return errors.New("not registered")
		}
		ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
		defer cancel()
		err := s.push(ctx, x, rec, m.Data)
		switch {
		case errors.Is(err, errGone):
			_ = s.store.Delete(to)
			return errors.New("not registered")
		case errors.Is(err, errAuth): // a push made with keys: they are there
			s.keys.Load().tokens.Drop(rec.Platform)
		}
		if err != nil {
			log.Printf("[relay] wake of %s by %s: %v", to, caller, err)
			return errors.New("push failed")
		}
		return nil
	}
	return errors.New("unknown op")
}

// which is those of addrs registered here: the devices a push wakes
// (phones), which Say shows as there. Anyone may ask (no more than whichGap
// apart): an address being a phone is all it tells.
func (s *Server) which(caller string, addrs []string) ([]string, error) {
	if len(addrs) > maxWhich {
		return nil, errors.New("too many addresses")
	}
	if !s.limit.allowWhich(caller, time.Now()) {
		return nil, errors.New("too many asks")
	}
	var out []string
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil {
			continue
		}
		if _, ok := s.store.Get(ip.String()); ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Server) push(ctx context.Context, x *cosign.Conn, rec Record, data string) error {
	k := s.keys.Load()
	if k == nil {
		return errors.New("no keys yet")
	}
	if rec.Platform == "apns" {
		jwt, err := k.tokens.APNs(ctx, x)
		if err != nil {
			return err
		}
		return k.pusher.APNs(ctx, jwt, rec.Token, rec.Sandbox, data)
	}
	access, err := k.tokens.Google(ctx, x)
	if err != nil {
		return err
	}
	return k.pusher.FCM(ctx, access, rec.Token, data)
}

// addrOf is a stream's remote IPv6 address in one spelling ("" none).
func addrOf(a net.Addr) string {
	var ip net.IP
	switch v := a.(type) {
	case *net.TCPAddr:
		ip = v.IP
	default:
		if h, _, err := net.SplitHostPort(a.String()); err == nil {
			ip = net.ParseIP(h)
		}
	}
	if ip == nil {
		return ""
	}
	return ip.String()
}

// limiter keeps callers from waking too often: a device by one caller once
// in pairGap, and callerHour wakes a caller in an hour.
type limiter struct {
	mu      sync.Mutex
	pairs   map[[2]string]time.Time
	hours   map[string][]time.Time
	whiches map[string]time.Time
}

func newLimiter() *limiter {
	return &limiter{pairs: map[[2]string]time.Time{}, hours: map[string][]time.Time{}, whiches: map[string]time.Time{}}
}

// allowWhich lets a caller ask which once in whichGap.
func (l *limiter) allowWhich(caller string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.whiches[caller]; ok && now.Sub(t) < whichGap {
		return false
	}
	for c, t := range l.whiches { // forget the old: the map stays small
		if now.Sub(t) >= whichGap {
			delete(l.whiches, c)
		}
	}
	l.whiches[caller] = now
	return true
}

func (l *limiter) allow(caller, to string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := [2]string{caller, to}
	if t, ok := l.pairs[k]; ok && now.Sub(t) < pairGap {
		return false
	}
	recent := l.hours[caller][:0]
	for _, t := range l.hours[caller] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= callerHour {
		l.hours[caller] = recent
		return false
	}
	l.pairs[k] = now
	l.hours[caller] = append(recent, now)
	return true
}
