package main

import (
	"context"
	"github.com/svanichkin/sayproto/discovery"
	"net"
	"testing"
)

func TestDiscoveryAndLegacyPing(t *testing.T) {
	addr, say, _, s := rig(t)
	c := discovery.Client{Self: discovery.Program{Discovery: 1, Name: "say-gui", App: "dev", Proto: 27, Min: 24}, Dial: func(ctx context.Context, a string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", a)
	}}
	m, err := c.Lookup(t.Context(), addr, nil)
	if err != nil || m.Card.API != "wake" || !m.Answer.API["wake"].Ready(1) || string(m.Answer.API["wake"].Extra["policy"]) != "1" {
		t.Fatal(m, err)
	}
	if reply := dial(t, addr, say).ask(message{Op: "ping"}); reply.Op != "ok" {
		t.Fatal(reply)
	}
	blank := new(Server)
	meta, _ := blank.publicMetadata()
	if meta.API["wake"].State != "down" || s.keys.Load() == nil {
		t.Fatal("bad readiness")
	}
}
