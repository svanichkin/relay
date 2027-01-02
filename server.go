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
	"sync/atomic"
	"time"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/cosign"
)

// The relay's protocol: JSON messages of the parties' own (cosign's
// control frames) on a TCP stream over Yggdrasil, the caller's address
// being the stream's (Yggdrasil proves it: it is the caller's key's).
//
//	→ {"op":"register","platform":"apns"|"fcm","token":"…","sandbox":false,"policy":{"Public":false}}
//	→ {"op":"unregister"}
//	→ {"op":"wake","to":"200:…","data":"…"}  data: opaque, ≤ maxData
//	→ {"op":"ping"}  is the relay there
//
// wake carries work (sayproto's work: "minute", "nonce"), each work taken
// once (limits.go). Which addresses are phones is told to no one.
//
//	→ {"op":"put","name":"relay.kv","data":"<base64>"}  admins only (RELAY_ADMIN)
//	← {"op":"ok"} | {"op":"error","error":"…"}
//
// While a wake is answered the relay may ask the caller to sign a provider
// token with it (cosign's "cosign" message); the caller answers those
// before the wake's answer comes.
type message struct {
	Restriction *Restriction `json:"restriction,omitempty"`
	Policy      *wakePolicy  `json:"policy,omitempty"`
	WakeKey     string       `json:"wakeKey,omitempty"`
	Signature   string       `json:"signature,omitempty"`
	Op          string       `json:"op"`
	Platform    string       `json:"platform,omitempty"`
	Token       string       `json:"token,omitempty"`
	Sandbox     bool         `json:"sandbox,omitempty"`
	To          string       `json:"to,omitempty"`
	Name        string       `json:"name,omitempty"`
	Minute      int64        `json:"minute,omitempty"` // wake: the work's (sayproto's work)
	Nonce       uint64       `json:"nonce,omitempty"`
	Data        string       `json:"data,omitempty"`
	Error       string       `json:"error,omitempty"`
}

const (
	maxData     = 2048             // a VoIP push carries 5 KB at most; the caller's sealed note is small
	idle        = 2 * time.Minute  // a connection quiet this long is closed
	pairGap     = 3 * time.Second  // one wake of a device by a caller this often
	callerHour  = 60               // wakes a caller may ask in an hour
	phoneMinute = 6                // wakes of one phone in a minute, all callers together
	phoneHour   = 30               // and in an hour
	pushTimeout = 20 * time.Second // a wake, its token's making included
	maxPut      = 64 << 10         // relay.kv is some 7 KB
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
	c = s.route(c)
	if c == nil {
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
		if m.Op == "wake" && !s.limit.spend(caller, m.Op, m.Minute, m.Nonce, timeNow()) {
			reply = message{Op: "error", Error: "no work"}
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
	case "ping":
		return nil
	case "register":
		if m.Policy == nil || !validTags(m.Policy.Delegates, 64) || (m.Platform != "apns" && m.Platform != "fcm") || m.Token == "" || len(m.Token) > 512 {
			return errors.New("bad registration")
		}
		return s.store.Put(caller, Record{Policy: m.Policy, Platform: m.Platform, Token: m.Token, Sandbox: m.Sandbox, Updated: time.Now().UTC()})
	case "restrict":
		to := addrOf(&net.TCPAddr{IP: net.ParseIP(m.To)})
		v := m.Restriction
		if to == "" || v == nil || v.Revision <= 0 || v.Revision > timeNow().Add(5*time.Minute).UnixNano() || !validTags(v.Deny, 4096) {
			return errors.New("bad restriction")
		}
		return s.store.Restrict(to, caller, *v)
	case "put":
		return s.put(caller, m)
	case "unregister":
		return s.store.Delete(caller)
	case "wake":
		to := addrOf(&net.TCPAddr{IP: net.ParseIP(m.To)})
		if to == "" || len(m.Data) > maxData {
			return errors.New("bad wake")
		}
		if !s.limit.allow(caller, to, timeNow()) {
			return errors.New("too many wakes")
		}
		rec, ok := s.store.Get(to)
		if !ok || !rec.allows(caller, to, m, timeNow()) { // a computer, or a phone with no pushes: as one woken, so no one learns which are phones
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
		defer cancel()
		err := s.push(ctx, x, rec, m.Data)
		switch {
		case errors.Is(err, errGone):
			_ = s.store.Delete(to)
			return nil // as one not registered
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
