package main

import (
	"bufio"
	"encoding/json"
	"net"
	"time"

	"github.com/svanichkin/sayproto/card"
	"github.com/svanichkin/sayproto/discovery"
)

// Keep the peeked bytes for the binary cosign reader, including a partial
// first header. No other frame on that connection is inspected here.
type prefixedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *prefixedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (s *Server) route(c net.Conn) net.Conn {
	if c.SetReadDeadline(time.Now().Add(idle)) != nil {
		return nil
	}
	br := bufio.NewReader(c)
	prefix, err := br.Peek(1)
	if err != nil {
		return nil
	}
	stream := &prefixedConn{c, br}
	switch prefix[0] {
	case 0:
		if c.SetReadDeadline(time.Time{}) != nil {
			return nil
		}
		return stream
	case 'W', 'C':
		_ = (discovery.Service{Snapshot: s.publicMetadata}).Serve(stream)
	}
	return nil
}

func (s *Server) publicMetadata() (discovery.Answer, card.Card) {
	state := "down"
	if s.keys.Load() != nil {
		state = "ready"
	}
	return discovery.Answer{Program: discovery.Program{Discovery: discovery.Version, Name: "say-relay", App: build, Proto: 27, Min: 24}, API: map[string]discovery.API{
		"wake": {V: 1, State: state, Access: "mixed", Extra: map[string]json.RawMessage{"policy": []byte("1"), "work": []byte(`{"bits":20,"ops":["wake"]}`)}},
	}}, card.Card{Kind: card.Service, Name: card.Plain("Say Relay"), API: "wake"}
}
