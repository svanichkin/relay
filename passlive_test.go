//go:build passlive && nobignum

package main

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"testing"
)

// TestPassLive runs inside the isolated network set up by saycore/testdata/passlive.
// The provider is an HTTP/2 test server. No real phone tokens or service keys.
func TestPassLive(t *testing.T) {
	addr, say, f, s := rig(t)
	c := dial(t, addr, say)
	// Prime the test provider token with the test signing party.
	if r := c.ask(message{Op: "register", Policy: &wakePolicy{Public: true}, Platform: "apns", Token: "abcd"}); r.Op != "ok" {
		t.Fatal(r.Error)
	}
	if r := c.ask(message{Op: "wake", To: "127.0.0.1", Data: "prime"}); r.Op != "ok" {
		t.Fatal(r.Error)
	}
	n := coreNode(t, true)
	defer n.Close()
	if err := n.Core.AddPeer(&url.URL{Scheme: "tcp", Host: "127.0.0.1:42691"}, ""); err != nil {
		t.Fatal(err)
	}
	ln, err := n.ListenTCP(7777)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go s.Serve(ln)
	fmt.Println(n.Core.Address().String())
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		f.mu.Lock()
		fmt.Println(len(f.apns) - 1)
		f.mu.Unlock()
	}
}
