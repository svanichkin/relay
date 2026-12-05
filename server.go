package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	"github.com/svanichkin/keyvault/cosign"
)

// The relay's protocol: JSON messages of the parties' own (cosign's
// control frames) on a TCP stream over Yggdrasil, the caller's address
// being the stream's (Yggdrasil proves it: it is the caller's key's).
//
//	→ {"op":"register","platform":"apns"|"fcm","token":"…","sandbox":false}
//	→ {"op":"unregister"}
//	→ {"op":"wake","to":"200:…","data":"…"}  data: opaque, ≤ maxData
//	← {"op":"ok"} | {"op":"error","error":"…"}
//
// While a wake is answered the relay may ask the caller to sign a provider
// token with it (cosign's "cosign" message); the caller answers those
// before the wake's answer comes.
type message struct {
	Op       string `json:"op"`
	Platform string `json:"platform,omitempty"`
	Token    string `json:"token,omitempty"`
	Sandbox  bool   `json:"sandbox,omitempty"`
	To       string `json:"to,omitempty"`
	Data     string `json:"data,omitempty"`
	Error    string `json:"error,omitempty"`
}

const (
	maxData     = 2048             // a VoIP push carries 5 KB at most; the caller's sealed note is small
	idle        = 2 * time.Minute  // a connection quiet this long is closed
	pairGap     = 3 * time.Second  // one wake of a device by a caller this often
	callerHour  = 60               // wakes a caller may ask in an hour
	pushTimeout = 20 * time.Second // a wake, its token's making included
)

// Server answers the relay's protocol.
type Server struct {
	store  *Store
	tokens *Tokens
	pusher *Pusher
	limit  *limiter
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
		if err := s.do(x, caller, m); err != nil {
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
		case errors.Is(err, errAuth):
			s.tokens.Drop(rec.Platform)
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
	if rec.Platform == "apns" {
		jwt, err := s.tokens.APNs(ctx, x)
		if err != nil {
			return err
		}
		return s.pusher.APNs(ctx, jwt, rec.Token, rec.Sandbox, data)
	}
	access, err := s.tokens.Google(ctx, x)
	if err != nil {
		return err
	}
	return s.pusher.FCM(ctx, access, rec.Token, data)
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
	mu    sync.Mutex
	pairs map[[2]string]time.Time
	hours map[string][]time.Time
}

func newLimiter() *limiter {
	return &limiter{pairs: map[[2]string]time.Time{}, hours: map[string][]time.Time{}}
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
