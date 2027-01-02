package main

import (
	"context"
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/cosign"
	"github.com/svanichkin/keyvault/ecdsa2p"
	"github.com/svanichkin/keyvault/rsa2p"

	"github.com/svanichkin/sayproto/work"
)

// fakes stands for Apple and Google: it checks what comes as they would
// (the provider token's signature with the whole key's public half) and
// answers as told.
type fakes struct {
	t          *testing.T
	ec         *stdecdsa.PublicKey
	rk         *rsa.PublicKey
	mu         sync.Mutex
	apns       []string // data of the pushes Apple took
	fcm        []string
	apnsCode   int
	apnsReason string // with apnsCode ("Unregistered" if none)
	tokenFail  bool   // Google's token endpoint refuses
}

func (f *fakes) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	switch {
	case strings.HasPrefix(r.URL.Path, "/3/device/"):
		if r.ProtoMajor != 2 || r.Header.Get("apns-push-type") != "voip" || r.Header.Get("apns-topic") != "app.say.voip" {
			http.Error(w, `{"reason":"BadRequest"}`, 400)
			return
		}
		if !verifyES256(strings.TrimPrefix(r.Header.Get("authorization"), "bearer "), f.ec) {
			w.WriteHeader(403)
			w.Write([]byte(`{"reason":"InvalidProviderToken"}`))
			return
		}
		if f.apnsCode != 0 {
			reason := f.apnsReason
			if reason == "" {
				reason = "Unregistered"
			}
			w.WriteHeader(f.apnsCode)
			w.Write([]byte(`{"reason":"` + reason + `"}`))
			return
		}
		var p struct{ Say string }
		json.Unmarshal(body, &p)
		f.apns = append(f.apns, p.Say)
	case r.URL.Path == "/token":
		form, _ := url.ParseQuery(string(body))
		if f.tokenFail || !verifyRS256(form.Get("assertion"), f.rk) || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		w.Write([]byte(`{"access_token":"ya29.fake","expires_in":3600}`))
	case strings.HasSuffix(r.URL.Path, "/messages:send"):
		if r.Header.Get("authorization") != "Bearer ya29.fake" {
			w.WriteHeader(401)
			return
		}
		var m struct {
			Message struct{ Data map[string]string }
		}
		json.Unmarshal(body, &m)
		f.fcm = append(f.fcm, m.Message.Data["say"])
	default:
		w.WriteHeader(404)
	}
}

func verifyES256(jwt string, pub *stdecdsa.PublicKey) bool {
	p := strings.Split(jwt, ".")
	if len(p) != 3 {
		return false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	h := sha256.Sum256([]byte(p[0] + "." + p[1]))
	return len(sig) == 64 && stdecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func verifyRS256(jwt string, pub *rsa.PublicKey) bool {
	p := strings.Split(jwt, ".")
	if len(p) != 3 {
		return false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	h := sha256.Sum256([]byte(p[0] + "." + p[1]))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
}

// rig is a relay on the loopback with fake Apple and Google, and Say's part.
func rig(t *testing.T) (addr string, say *keyvault.Party, f *fakes, s *Server) {
	addr, relay, say, f, s := bare(t)
	if err := s.install(relay); err != nil {
		t.Fatal(err)
	}
	return addr, say, f, s
}

// bare is a rig whose relay has no keys yet; the loopback is its admin.
func bare(t *testing.T) (addr string, relay, say *keyvault.Party, f *fakes, s *Server) {
	ec, _ := stdecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs, ss, err := ecdsa2p.DealFromKey(ec, 1024, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ga, gb, _ := rsa2p.Split(rk)
	f = &fakes{t: t, ec: &ec.PublicKey, rk: &rk.PublicKey}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.handler))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	mk := func(role string) *keyvault.Party {
		return &keyvault.Party{Role: role, APNs: &keyvault.APNs{KeyID: "ABC123DEFG", TeamID: "TEAM123456"},
			Google: &keyvault.Google{ClientEmail: "push@p.iam.gserviceaccount.com", PrivateKeyID: "k1", ProjectID: "p", TokenURI: srv.URL + "/token"}}
	}
	relay, say = mk("relay"), mk("say")
	relay.APNs.SetShard(rs)
	say.APNs.SetShard(ss)
	relay.Google.SetShare(ga)
	say.Google.SetShare(gb)

	p := newPusher("app.say", "p")
	p.HTTP, p.APNsProd, p.APNsDev, p.FCMBase = srv.Client(), srv.URL, srv.URL, srv.URL
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s = &Server{store: store, pusher: p, limit: newLimiter(), dir: t.TempDir(), admins: parseAdmins("127.0.0.1")}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.Serve(l)
	return l.Addr().String(), relay, say, f, s
}

// client is Say talking to the relay: it answers the relay's signing
// requests while it waits for an answer.
type client struct {
	t   *testing.T
	x   *cosign.Conn
	say *keyvault.Party
}

func dial(t *testing.T, addr string, say *keyvault.Party) *client {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &client{t: t, x: cosign.NewConn(c), say: say}
}

func (c *client) ask(m message) message {
	c.t.Helper()
	if m.Op == "wake" && m.Nonce == 0 && m.Minute == 0 {
		m.Minute, m.Nonce = work.Find("127.0.0.1", m.Op, timeNow(), work.Bits)
	}
	b, _ := json.Marshal(m)
	if err := c.x.WriteControl(b); err != nil {
		c.t.Fatal(err)
	}
	for {
		b, err := c.x.ReadControl(context.Background())
		if err != nil {
			c.t.Fatal(err)
		}
		if req, ok := cosign.ParseRequest(b); ok {
			if err := cosign.SayServe(context.Background(), c.x, c.say, req, timeNow()); err != nil {
				c.t.Fatal("Say refused to sign:", err)
			}
			continue
		}
		var r message
		json.Unmarshal(b, &r)
		return r
	}
}

// A device registers; a caller wakes it: the push reaches Apple (then
// Google) with the provider token the relay and Say signed together, and
// the caller's sealed note. A dead token forgets the device.
func TestWake(t *testing.T) {
	// Generating independent work can take longer than pairGap under -race.
	// Both requests represent the same instant on the relay clock.
	clock := timeNow
	now := clock()
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = clock })
	addr, say, f, s := rig(t)
	c := dial(t, addr, say)
	if r := c.ask(message{Op: "register", Policy: &wakePolicy{Public: true}, Platform: "apns", Token: "abcd"}); r.Op != "ok" {
		t.Fatal("register:", r.Error)
	}
	// Over the loopback the device and the caller are one address.
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "sealed-1"}); r.Op != "ok" {
		t.Fatal("wake:", r.Error)
	}
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "sealed-2"}); r.Op != "error" || r.Error != "too many wakes" {
		t.Fatalf("expected the pair rate limit, got %+v", r)
	}
	if len(f.apns) != 1 || f.apns[0] != "sealed-1" {
		t.Fatalf("Apple got %v", f.apns)
	}

	s.limit = newLimiter()
	if r := c.ask(message{Op: "register", Policy: &wakePolicy{Public: true}, Platform: "fcm", Token: "fcm-token"}); r.Op != "ok" {
		t.Fatal("register fcm:", r.Error)
	}
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "sealed-3"}); r.Op != "ok" {
		t.Fatal("wake fcm:", r.Error)
	}
	if len(f.fcm) != 1 || f.fcm[0] != "sealed-3" {
		t.Fatalf("Google got %v", f.fcm)
	}

	s.limit = newLimiter()
	c.ask(message{Op: "register", Policy: &wakePolicy{Public: true}, Platform: "apns", Token: "dead"})
	f.apnsCode = 410
	// Dead, then not registered at all: answered as one woken, so no one
	// learns which addresses are phones.
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "x"}); r.Op != "ok" {
		t.Fatal("a dead token told of:", r.Error)
	}
	if _, ok := s.store.Get("127.0.0.1"); ok {
		t.Fatal("a dead token kept")
	}
	s.limit = newLimiter()
	pushed := len(f.apns) + len(f.fcm)
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "x"}); r.Op != "ok" || len(f.apns)+len(f.fcm) != pushed {
		t.Fatalf("one not registered: %+v, %d pushes", r, len(f.apns)+len(f.fcm)-pushed)
	}
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: strings.Repeat("x", maxData+1)}); r.Op != "error" {
		t.Fatal("a note too large let through")
	}
}

// Without relay.kv the relay registers but wakes none; an admin puts the
// relay's part (never Say's, never a stranger) and the wake goes.
func TestPut(t *testing.T) {
	addr, relay, say, f, s := bare(t)
	c := dial(t, addr, say)
	if r := c.ask(message{Op: "register", Policy: &wakePolicy{Public: true}, Platform: "apns", Token: "abcd"}); r.Op != "ok" {
		t.Fatal("register:", r.Error)
	}
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "early"}); r.Op != "error" {
		t.Fatal("woke without keys")
	}
	file := func(p *keyvault.Party) string {
		path := filepath.Join(t.TempDir(), "x.kv")
		if err := p.Write(path); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(path)
		return base64.StdEncoding.EncodeToString(b)
	}
	if r := c.ask(message{Op: "put", Name: partName, Data: file(say)}); r.Op != "error" {
		t.Fatal("Say's part taken")
	}
	if r := c.ask(message{Op: "put", Name: "seed", Data: file(relay)}); r.Op != "error" {
		t.Fatal("another name taken")
	}
	if r := c.ask(message{Op: "put", Name: partName, Data: file(relay)}); r.Op != "ok" {
		t.Fatal("put:", r.Error)
	}
	if _, err := keyvault.Read(filepath.Join(s.dir, partName)); err != nil {
		t.Fatal("relay.kv not kept:", err)
	}
	s.limit = newLimiter()
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "sealed"}); r.Op != "ok" {
		t.Fatal("wake:", r.Error)
	}
	if len(f.apns) != 1 || f.apns[0] != "sealed" {
		t.Fatalf("Apple got %v", f.apns)
	}

	s.admins = parseAdmins("201:87b5::1")
	if r := c.ask(message{Op: "put", Name: partName, Data: file(relay)}); r.Op != "error" {
		t.Fatal("a stranger put")
	}
}

func TestSeed(t *testing.T) {
	dir := t.TempDir()
	a, err := loadOrMakeSeed(dir)
	if err != nil || seedAddr(a) == "" {
		t.Fatal(a, err)
	}
	b, err := loadOrMakeSeed(dir)
	if err != nil || a != b {
		t.Fatal("the seed changed on the second start")
	}
	if !strings.HasPrefix(seedAddr(a), "20") {
		t.Fatal("not a Yggdrasil address:", seedAddr(a))
	}
}

// The relay says it is there; which addresses are phones it tells no one
// (Say before protocol 25 asked by "which").
func TestPing(t *testing.T) {
	addr, say, _, _ := rig(t)
	c := dial(t, addr, say)
	if r := c.ask(message{Op: "ping"}); r.Op != "ok" {
		t.Fatalf("ping: %+v", r)
	}
	c.ask(message{Op: "register", Policy: &wakePolicy{Public: true}, Platform: "apns", Token: "abcd"})
	if r := c.ask(message{Op: "which"}); r.Error != "unknown op" {
		t.Fatalf("which: %+v", r)
	}
}

// wake without work, or with another's, is refused.
func TestWork(t *testing.T) {
	addr, say, _, _ := rig(t)
	c := dial(t, addr, say)
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Minute: 1, Nonce: 1}); r.Error != "no work" {
		t.Fatal("wake without work:", r)
	}
	m, n := work.Find("127.0.0.2", "wake", timeNow(), work.Bits)
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Minute: m, Nonce: n}); r.Error != "no work" {
		t.Fatal("another's work taken:", r)
	}
	m, n = work.Find("127.0.0.1", "other", timeNow(), work.Bits)
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Minute: m, Nonce: n}); r.Error != "no work" {
		t.Fatal("another op's work taken for wake:", r)
	}
}
