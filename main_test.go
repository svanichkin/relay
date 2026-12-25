package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ygg "github.com/svanichkin/ygg"
	ycfg "github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"

	"github.com/svanichkin/keyvault/cosign"
)

// quiet is a core's logger that says nothing.
type quiet struct{}

func (quiet) Printf(string, ...any) {}
func (quiet) Println(...any)        {}
func (quiet) Infof(string, ...any)  {}
func (quiet) Infoln(...any)         {}
func (quiet) Warnf(string, ...any)  {}
func (quiet) Warnln(...any)         {}
func (quiet) Errorf(string, ...any) {}
func (quiet) Errorln(...any)        {}
func (quiet) Debugf(string, ...any) {}
func (quiet) Debugln(...any)        {}
func (quiet) Traceln(...any)        {}

// coreNode is a Yggdrasil core of no peers on the internet; with a netstack
// when stack (ygg.New would go to the public peers).
func coreNode(t *testing.T, stack bool) *ygg.Node {
	t.Helper()
	cfg := ycfg.GenerateConfig()
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	c, err := core.New(cfg.Certificate, quiet{})
	if err != nil {
		t.Fatal(err)
	}
	n := &ygg.Node{Core: c, Config: cfg}
	if stack {
		if _, err := n.StartNetstack(); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

// peered is a relay's node and admins' nodes peered with it over the
// loopback (each put closes its node).
func peered(t *testing.T, admins int) (relay *ygg.Node, admin []*ygg.Node) {
	t.Helper()
	relay = coreNode(t, true)
	ln, err := relay.Core.Listen(&url.URL{Scheme: "tcp", Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Skipf("no TCP listener here: %v", err)
	}
	u, _ := url.Parse("tcp://" + ln.Addr().String())
	for range admins {
		a := coreNode(t, true)
		if err := a.Core.AddPeer(u, ""); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := a.WaitConnected(ctx, 20*time.Millisecond)
		cancel()
		if err != nil {
			t.Fatalf("peering: %v", err)
		}
		admin = append(admin, a)
	}
	return relay, admin
}

// addrs is the nodes' addresses, comma-separated (RELAY_ADMIN's).
func addrs(ns []*ygg.Node) string {
	var a []string
	for _, n := range ns {
		a = append(a, n.Core.Address().String())
	}
	return strings.Join(a, ",")
}

// nodes makes newNode hand out these, in turn (an error past them).
func nodes(t *testing.T, ns ...*ygg.Node) {
	t.Helper()
	was := newNode
	t.Cleanup(func() { newNode = was })
	newNode = func(string) (*ygg.Node, error) {
		if len(ns) == 0 {
			return nil, errors.New("no node")
		}
		n := ns[0]
		ns = ns[1:]
		return n, nil
	}
}

// relayEnv sets the relay's environment: its data in dir, no status page.
func relayEnv(t *testing.T, dir, admins string) {
	t.Setenv("RELAY_DATA", dir)
	t.Setenv("RELAY_PORT", "")
	t.Setenv("RELAY_HTTP", "")
	t.Setenv("APNS_TOPIC", "app.say")
	t.Setenv("RELAY_ADMIN", admins)
}

// waitRunning waits for the relay to say it runs.
func waitRunning(t *testing.T, st *status, done <-chan error) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !strings.HasPrefix(st.text(), "running"); time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatal("the relay ended:", err)
		default:
		}
		if time.Now().After(end) {
			t.Fatal("the relay did not start")
		}
	}
}

// The relay as it runs: its keys from the data folder, an admin putting
// them anew over Yggdrasil, the end with its context.
func TestRunAndPut(t *testing.T) {
	_, relayPart, _, _, _ := bare(t)
	relayNode, admins := peered(t, 3)
	dir := t.TempDir()
	if err := relayPart.Write(filepath.Join(dir, partName)); err != nil {
		t.Fatal(err)
	}
	relayEnv(t, dir, addrs([]*ygg.Node{admins[0], admins[2]})) // the second no admin
	nodes(t, append([]*ygg.Node{relayNode}, admins...)...)
	ctx, cancel := context.WithCancel(context.Background())
	st := &status{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, st) }()
	waitRunning(t, st, done)
	if !strings.Contains(st.text(), "keys loaded") {
		t.Fatal(st.text())
	}

	kv := filepath.Join(t.TempDir(), "relay.kv")
	relayPart.Write(kv)
	seedFile := filepath.Join(t.TempDir(), "admin-seed")
	os.WriteFile(seedFile, []byte(newSeed()), 0o600)
	to := relayNode.Core.Address().String()
	if err := putPart(kv, to, seedFile, sayPort); err != nil {
		t.Fatal("put:", err)
	}
	// one not an admin: refused
	if err := putPart(kv, to, seedFile, sayPort); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatal("put by a stranger:", err)
	}

	// no relay at that port: dialled until the wait is over
	wasWait, wasRetry := putWait, putRetry
	putWait, putRetry = 300*time.Millisecond, 20*time.Millisecond
	defer func() { putWait, putRetry = wasWait, wasRetry }()
	if err := putPart(kv, to, seedFile, 0); err == nil {
		t.Fatal("put to no one")
	}

	cancel()
	select {
	case <-done: // the listener closed
	case <-time.After(10 * time.Second):
		t.Fatal("the relay went on after its end")
	}
}

// A relay whose answers are no answers: the line closed, not JSON.
func TestPutBadRelay(t *testing.T) {
	relayNode, admins := peered(t, 2)
	nodes(t, admins...)
	wasWait := putWait
	putWait = 3 * time.Second // the line closed may not tell: the answer waited for so long
	defer func() { putWait = wasWait }()
	for _, port := range []int{7701, 7702} {
		l, err := relayNode.ListenTCP(port)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func(port int) {
			c, err := l.Accept()
			if err != nil {
				return
			}
			x := cosign.NewConn(c)
			x.ReadControl(context.Background())
			if port == 7702 {
				x.WriteControl([]byte("not json"))
			}
			x.Close()
		}(port)
	}
	_, relayPart, _, _, _ := bare(t)
	kv := filepath.Join(t.TempDir(), "relay.kv")
	relayPart.Write(kv)
	seedFile := filepath.Join(t.TempDir(), "admin-seed")
	os.WriteFile(seedFile, []byte(newSeed()), 0o600)
	to := relayNode.Core.Address().String()
	if err := putPart(kv, to, seedFile, 7701); err == nil {
		t.Fatal("no answer taken")
	}
	if err := putPart(kv, to, seedFile, 7702); err == nil {
		t.Fatal("a broken answer taken")
	}
}

func TestPutArgs(t *testing.T) {
	nodes(t)
	dir := t.TempDir()
	seedFile := filepath.Join(dir, "seed")
	os.WriteFile(seedFile, []byte(newSeed()), 0o600)
	junk := filepath.Join(dir, "junk")
	os.WriteFile(junk, []byte("junk"), 0o600)
	_, relayPart, sayPart, _, _ := bare(t)
	kv, sayKV := filepath.Join(dir, "relay.kv"), filepath.Join(dir, "say.kv")
	relayPart.Write(kv)
	sayPart.Write(sayKV)
	for _, c := range []struct{ file, to, key string }{
		{kv, "nonsense", seedFile},
		{kv, "200::1", ""},
		{filepath.Join(dir, "none"), "200::1", seedFile},
		{junk, "200::1", seedFile},
		{sayKV, "200::1", seedFile},
		{kv, "200::1", filepath.Join(dir, "none")},
		{kv, "200::1", junk},
		{kv, "200::1", seedFile}, // no node
	} {
		if err := putPart(c.file, c.to, c.key, sayPort); err == nil {
			t.Fatalf("put %+v", c)
		}
	}
}

// What stops the relay before it serves.
func TestRunFails(t *testing.T) {
	_, relayPart, sayPart, _, _ := bare(t)
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o600)
	start := func(dir string) error {
		relayEnv(t, dir, "")
		return run(context.Background(), &status{})
	}
	t.Setenv("RELAY_PORT", "x")
	if run(context.Background(), &status{}) == nil {
		t.Fatal("a port of nonsense")
	}
	if start(filepath.Join(file, "sub")) == nil {
		t.Fatal("data in a file")
	}
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "seed"), []byte("nonsense"), 0o600)
	if start(bad) == nil {
		t.Fatal("a seed of nonsense")
	}
	bad = t.TempDir()
	os.WriteFile(filepath.Join(bad, "devices.json"), []byte("{"), 0o600)
	if start(bad) == nil {
		t.Fatal("devices of nonsense")
	}

	// relay.kv Say's, then a folder: on without keys, until the node fails
	nodes(t)
	bad = t.TempDir()
	sayPart.Write(filepath.Join(bad, partName))
	if start(bad) == nil {
		t.Fatal("no node")
	}
	bad = t.TempDir()
	os.Mkdir(filepath.Join(bad, partName), 0o700)
	os.Unsetenv("RELAY_HTTP") // the page at its default, one that cannot be: logged
	wasAddr := statusAddr
	statusAddr = "256.0.0.1:1"
	defer func() { statusAddr = wasAddr }()
	os.Setenv("RELAY_DATA", bad)
	if run(context.Background(), &status{}) == nil {
		t.Fatal("no node")
	}

	// a node with no netstack: nothing to listen with
	nodes(t, coreNode(t, false))
	good := t.TempDir()
	relayPart.Write(filepath.Join(good, partName))
	if start(good) == nil {
		t.Fatal("listened with no netstack")
	}
	// no temporary folder for the node's config
	t.Setenv("TMPDIR", filepath.Join(file, "sub"))
	if start(good) == nil {
		t.Fatal("a config nowhere")
	}
}

func TestCLI(t *testing.T) {
	if cli(context.Background(), []string{"-genkey"}) != nil || cli(context.Background(), []string{"-h"}) != nil {
		t.Fatal("-genkey, -h")
	}
	if cli(context.Background(), []string{"-nonsense"}) == nil {
		t.Fatal("a flag of nonsense")
	}
	if cli(context.Background(), []string{"-put", "x"}) == nil {
		t.Fatal("-put without -to")
	}
	t.Setenv("RELAY_PORT", "x")
	if cli(context.Background(), nil) == nil {
		t.Fatal("the relay with a port of nonsense")
	}
	was, wasArgs := fatal, os.Args
	defer func() { fatal, os.Args = was, wasArgs }()
	var fatals int
	fatal = func(...any) { fatals++ }
	os.Args = []string{"relay", "-genkey"}
	main()
	os.Args = []string{"relay", "-nonsense"}
	main()
	if fatals != 1 {
		t.Fatalf("%d fatal", fatals)
	}
}
