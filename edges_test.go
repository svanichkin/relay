package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/cosign"
)

// answering is a server that answers every request with code and body.
func answering(t *testing.T, code int, body string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// pusherAt sends everything to base.
func pusherAt(base string) *Pusher {
	p := newPusher("app.say", "p")
	p.APNsProd, p.APNsDev, p.FCMBase = base, base, base
	return p
}

func TestPushAnswers(t *testing.T) {
	ctx := context.Background()
	gone := answering(t, 410, `{}`)
	if pusherAt(gone.URL).APNs(ctx, "j", "tok", true, "d") != errGone {
		t.Fatal("APNs 410")
	}
	if pusherAt(answering(t, 403, `{"reason":"ExpiredProviderToken"}`).URL).APNs(ctx, "j", "tok", false, "d") != errAuth {
		t.Fatal("APNs 403")
	}
	if err := pusherAt(answering(t, 500, `{"reason":"InternalServerError"}`).URL).APNs(ctx, "j", "tok", false, "d"); err == nil || err == errGone {
		t.Fatal("APNs 500:", err)
	}
	if pusherAt(answering(t, 404, ``).URL).FCM(ctx, "a", "tok", "d") != errGone ||
		pusherAt(answering(t, 400, `"UNREGISTERED"`).URL).FCM(ctx, "a", "tok", "d") != errGone {
		t.Fatal("FCM gone")
	}
	if pusherAt(answering(t, 401, ``).URL).FCM(ctx, "a", "tok", "d") != errAuth {
		t.Fatal("FCM 401")
	}
	if err := pusherAt(answering(t, 500, `x`).URL).FCM(ctx, "a", "tok", "d"); err == nil || err == errGone {
		t.Fatal("FCM 500:", err)
	}
	if _, _, err := pusherAt("").GoogleToken(ctx, answering(t, 400, `{"error":"invalid_grant"}`).URL, "j"); err == nil {
		t.Fatal("a token refused taken")
	}

	// no request to make; no server there
	bad := pusherAt("http://bad\x7f")
	if bad.APNs(ctx, "j", "t", false, "d") == nil || bad.FCM(ctx, "a", "t", "d") == nil {
		t.Fatal("a request of nonsense")
	}
	if _, _, err := bad.GoogleToken(ctx, "http://bad\x7f", "j"); err == nil {
		t.Fatal("a token's request of nonsense")
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	off := pusherAt(closed.URL)
	if off.APNs(ctx, "j", "t", false, "d") == nil || off.FCM(ctx, "a", "t", "d") == nil {
		t.Fatal("pushed to no server")
	}
	if _, _, err := off.GoogleToken(ctx, closed.URL, "j"); err == nil {
		t.Fatal("a token from no server")
	}
}

// tcpPipe is one end of a pipe that says it comes from 127.0.0.1.
type tcpPipe struct{ net.Conn }

func (tcpPipe) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func TestServerEdges(t *testing.T) {
	_, relay, _, _, s := bare(t)

	// keys: an APNs key with no topic
	s.pusher.Topic = ""
	if s.install(relay) == nil {
		t.Fatal("an APNs key with no topic")
	}
	s.pusher.Topic = "app.say"

	// put: a file of nonsense, a folder that is not, relay.kv a folder
	if s.put("127.0.0.1", message{Name: partName, Data: "!!"}) == nil {
		t.Fatal("put of nonsense")
	}
	path := filepath.Join(t.TempDir(), "x.kv")
	relay.Write(path)
	b, _ := os.ReadFile(path)
	good := message{Name: partName, Data: base64.StdEncoding.EncodeToString(b)}
	dir := s.dir
	s.dir = filepath.Join(dir, "none")
	if s.put("127.0.0.1", good) == nil {
		t.Fatal("put into no folder")
	}
	s.dir = dir
	os.MkdirAll(filepath.Join(dir, partName, "x"), 0o700)
	if s.put("127.0.0.1", good) == nil {
		t.Fatal("put over a folder")
	}

	// the protocol's refusals
	ctx := context.Background()
	for _, m := range []message{
		{Op: "register", Platform: "nonesuch", Token: "t"},
		{Op: "wake", To: "127.0.0.1"},
		{Op: "nonesuch"},
	} {
		if s.do(nil, "127.0.0.1", m) == nil {
			t.Fatalf("%+v done", m)
		}
	}
	if s.do(nil, "127.0.0.1", message{Op: "unregister"}) != nil {
		t.Fatal("unregister")
	}

	// Say gone while a token is made: no wake
	if err := s.install(relay); err != nil {
		t.Fatal(err)
	}
	s.store.Put("127.0.0.1", Record{Platform: "apns", Token: "t"})
	s.limit = newLimiter() // the refusals' wake took its turn
	a, b2 := net.Pipe()
	defer a.Close()
	x := cosign.NewConn(a)
	go func() { // Say's side refuses to sign: the token not made
		cosign.NewConn(b2).ReadControl(ctx)
		b2.Close()
	}()
	if s.do(x, "127.0.0.1", message{Op: "wake", To: "127.0.0.1"}) == nil {
		t.Fatal("woke with no token")
	}
	s.limit = newLimiter()
	s.store.Put("127.0.0.1", Record{Platform: "fcm", Token: "t"})
	if s.push(ctx, cosign.NewConn(a), Record{Platform: "fcm"}, "") == nil {
		t.Fatal("pushed with no token")
	}
	s.keys.Load().tokens.Drop("fcm")

	// connections: one of no address, one of nonsense, one gone before its answer
	pipe := func(peer func(c net.Conn)) net.Conn {
		ours, theirs := net.Pipe()
		go peer(theirs)
		return ours
	}
	s.handle(pipe(func(c net.Conn) { c.Close() }))
	s.handle(tcpPipe{pipe(func(c net.Conn) { cosign.NewConn(c).WriteControl([]byte("{")); c.Close() })})
	s.handle(tcpPipe{pipe(func(c net.Conn) {
		m, _ := json.Marshal(message{Op: "unregister"})
		cosign.NewConn(c).WriteControl(m)
		c.Close()
	})})
	noAddr, _ := net.Pipe()

	if addrOf(&net.UDPAddr{IP: net.ParseIP("200::1"), Port: 5}) != "200::1" || addrOf(noAddr.RemoteAddr()) != "" {
		t.Fatal("addrOf")
	}
}

// Through a whole wake: a provider token refused (dropped), Google's token
// endpoint refusing.
func TestWakeRefused(t *testing.T) {
	addr, say, f, s := rig(t)
	c := dial(t, addr, say)
	c.ask(message{Op: "register", Platform: "apns", Token: "abcd"})
	f.apnsCode, f.apnsReason = 403, "InvalidProviderToken"
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "x"}); r.Op != "error" {
		t.Fatal("woke with a token refused")
	}
	if s.keys.Load().tokens.apns != "" {
		t.Fatal("the refused token kept")
	}
	s.limit = newLimiter()
	c.ask(message{Op: "register", Platform: "fcm", Token: "f"})
	f.tokenFail = true
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "x"}); r.Op != "error" {
		t.Fatal("woke with no Google token")
	}
}

func TestTokens(t *testing.T) {
	ctx := context.Background()
	empty := newTokens(&keyvault.Party{}, nil)
	if _, err := empty.APNs(ctx, nil); err == nil {
		t.Fatal("APNs with no key")
	}
	if _, err := empty.Google(ctx, nil); err == nil {
		t.Fatal("Google with no key")
	}
	_, relay, _, _, _ := bare(t)
	tk := newTokens(relay, nil)
	tk.google, tk.googleEnd = "cached", time.Now().Add(time.Hour)
	if g, err := tk.Google(ctx, nil); err != nil || g != "cached" {
		t.Fatal("not the cached token")
	}
	tk.Drop("fcm")
	a, b := net.Pipe()
	b.Close()
	if _, err := tk.Google(ctx, cosign.NewConn(a)); err == nil {
		t.Fatal("a Google token with no Say")
	}
	if _, err := tk.APNs(ctx, cosign.NewConn(a)); err == nil {
		t.Fatal("an APNs token with no Say")
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter()
	now := time.Now()
	l.allowWhich("a", now)
	if !l.allowWhich("b", now.Add(whichGap)) || len(l.whiches) != 1 {
		t.Fatal("the old which not forgotten")
	}
	l.hours["c"] = []time.Time{now.Add(-2 * time.Hour)}
	for i := range callerHour {
		if !l.allow("c", strings.Repeat("x", i+1), now) {
			t.Fatalf("wake %d refused", i)
		}
	}
	if l.allow("c", "other", now) {
		t.Fatal("past the hour's wakes")
	}
}

func TestStoreEdges(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "devices.json"), 0o700)
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("devices.json a folder")
	}
	for _, b := range []string{"{", `{"x":5}`} {
		dir = t.TempDir()
		os.WriteFile(filepath.Join(dir, "devices.json"), []byte(b), 0o600)
		if _, err := OpenStore(dir); err == nil {
			t.Fatalf("%s opened", b)
		}
	}
	if recName("not an ip") == recName("200::1") {
		t.Fatal("names")
	}
	for _, sealed := range []string{"!!", "AAAA", base64.StdEncoding.EncodeToString(make([]byte, 64))} {
		if _, ok := open("200::1", sealed); ok {
			t.Fatalf("%q opened", sealed)
		}
	}
	dir = t.TempDir()
	s, _ := OpenStore(dir)
	if s.Delete("200::1") != nil {
		t.Fatal("delete of none")
	}
	os.MkdirAll(filepath.Join(dir, "devices.json", "x"), 0o700) // renamed over: fails
	if s.Put("200::1", Record{}) == nil {
		t.Fatal("written over a folder")
	}
	s.path = filepath.Join(dir, "none", "devices.json")
	if s.Put("200::1", Record{}) == nil {
		t.Fatal("written into no folder")
	}
}

func TestSeedEdges(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "seed"), 0o700)
	if _, err := loadOrMakeSeed(dir); err == nil {
		t.Fatal("a seed folder")
	}
	if _, err := loadOrMakeSeed(filepath.Join(dir, "none")); err == nil {
		t.Fatal("a seed in no folder")
	}
	if seedAddr("!!") != "" || seedAddr("AAAA") != "" {
		t.Fatal("a seed of nonsense")
	}
	if zeroBits([32]byte{}) != 256 {
		t.Fatal("all zero")
	}
}

func TestStatusPage(t *testing.T) {
	st := &status{}
	if st.text() != "starting" {
		t.Fatal(st.text())
	}
	st.set(func() string { return "running" })
	w := httptest.NewRecorder()
	st.handler().ServeHTTP(w, httptest.NewRequest("GET", "/status", nil))
	if strings.TrimSpace(w.Body.String()) != "running" {
		t.Fatal(w.Body.String())
	}
}
