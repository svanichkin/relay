package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/svanichkin/keyvault"
	"github.com/svanichkin/keyvault/cosign"
)

// An APNs provider token lives an hour at Apple; it is made again after
// apnsRenew. A Google access token is used until renewBefore its end.
const (
	apnsRenew   = 40 * time.Minute
	renewBefore = 5 * time.Minute
)

// Tokens are the provider tokens the relay pushes with, made with a Say
// that is connected when the last one is old (the relay alone cannot).
type Tokens struct {
	part   *keyvault.Party
	pusher *Pusher

	mu        sync.Mutex
	apns      string
	apnsAt    time.Time
	google    string
	googleEnd time.Time
	now       func() time.Time
}

func newTokens(part *keyvault.Party, p *Pusher) *Tokens {
	return &Tokens{part: part, pusher: p, now: time.Now}
}

// APNs is a fresh APNs provider token, made with the Say on x if needed.
func (t *Tokens) APNs(ctx context.Context, x *cosign.Conn) (string, error) {
	if t.part.APNs == nil {
		return "", errors.New("no APNs key")
	}
	t.mu.Lock()
	defer t.mu.Unlock() // one making at a time; the others wait for it
	now := t.now()
	if t.apns != "" && now.Sub(t.apnsAt) < apnsRenew {
		return t.apns, nil
	}
	tok, err := cosign.RelayAPNs(ctx, x, t.part.APNs, now)
	if err != nil {
		return "", err
	}
	t.apns, t.apnsAt = tok, now
	return tok, nil
}

// Google is a fresh FCM access token, made with the Say on x if needed.
func (t *Tokens) Google(ctx context.Context, x *cosign.Conn) (string, error) {
	g := t.part.Google
	if g == nil {
		return "", errors.New("no Google key")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if t.google != "" && now.Before(t.googleEnd.Add(-renewBefore)) {
		return t.google, nil
	}
	jwt, err := cosign.RelayGoogle(ctx, x, g, now)
	if err != nil {
		return "", err
	}
	access, life, err := t.pusher.GoogleToken(ctx, g.TokenURI, jwt)
	if err != nil {
		return "", err
	}
	t.google, t.googleEnd = access, now.Add(life)
	return access, nil
}

// Drop forgets a refused token: the next push makes another.
func (t *Tokens) Drop(platform string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if platform == "apns" {
		t.apns = ""
	} else {
		t.google = ""
	}
}
