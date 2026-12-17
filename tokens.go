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
// apnsRenew and used until apnsLife (a new one not made by then). A Google
// access token is made again renewBefore its end and used until lastUse
// before it.
const (
	apnsRenew   = 40 * time.Minute
	apnsLife    = 55 * time.Minute
	renewBefore = 5 * time.Minute
	lastUse     = time.Minute
)

// Tokens are the provider tokens the relay pushes with, made with a Say
// that is connected when the last one is old (the relay alone cannot).
type Tokens struct {
	part   *keyvault.Party
	pusher *Pusher
	apns   *cached
	google *cached
	now    func() time.Time
}

func newTokens(part *keyvault.Party, p *Pusher) *Tokens {
	return &Tokens{part: part, pusher: p, apns: newCached(), google: newCached(), now: time.Now}
}

// cached is one provider token: made again after renew, used until end.
// One making at a time, with the Say of the wake that found the token old.
// That Say may be anyone's and may stall its signing to the wake's end, or
// spoil it: while the old token still serves, the other wakes use it and
// do not wait, and a making that fails leaves it in use.
type cached struct {
	mu         sync.Mutex
	tok        string
	renew, end time.Time
	making     chan struct{} // holds one while a token is made
}

func newCached() *cached { return &cached{making: make(chan struct{}, 1)} }

// get is the token, made by mk if old. mk returns the new token, when
// to make it again and when to stop using it.
func (c *cached) get(ctx context.Context, now func() time.Time, mk func(time.Time) (string, time.Time, time.Time, error)) (string, error) {
	tok, fresh, usable := c.peek(now())
	if fresh {
		return tok, nil
	}
	select {
	case c.making <- struct{}{}:
	default:
		if usable { // being made by another wake: the old one serves meanwhile
			return tok, nil
		}
		select {
		case c.making <- struct{}{}:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	defer func() { <-c.making }()
	t := now()
	tok, fresh, usable = c.peek(t) // made while this one waited
	if fresh {
		return tok, nil
	}
	made, renew, end, err := mk(t)
	if err != nil {
		if usable {
			return tok, nil
		}
		return "", err
	}
	c.mu.Lock()
	c.tok, c.renew, c.end = made, renew, end
	c.mu.Unlock()
	return made, nil
}

// peek is the token at t: fresh (no need to make another), usable (still
// taken by Apple or Google).
func (c *cached) peek(t time.Time) (tok string, fresh, usable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok == "" {
		return "", false, false
	}
	return c.tok, t.Before(c.renew), t.Before(c.end)
}

// drop forgets the token: the next push makes another.
func (c *cached) drop() {
	c.mu.Lock()
	c.tok = ""
	c.mu.Unlock()
}

// APNs is a fresh APNs provider token, made with the Say on x if needed.
func (t *Tokens) APNs(ctx context.Context, x *cosign.Conn) (string, error) {
	if t.part.APNs == nil {
		return "", errors.New("no APNs key")
	}
	return t.apns.get(ctx, t.now, func(now time.Time) (string, time.Time, time.Time, error) {
		tok, err := cosign.RelayAPNs(ctx, x, t.part.APNs, now)
		return tok, now.Add(apnsRenew), now.Add(apnsLife), err
	})
}

// Google is a fresh FCM access token, made with the Say on x if needed.
func (t *Tokens) Google(ctx context.Context, x *cosign.Conn) (string, error) {
	g := t.part.Google
	if g == nil {
		return "", errors.New("no Google key")
	}
	return t.google.get(ctx, t.now, func(now time.Time) (string, time.Time, time.Time, error) {
		jwt, err := cosign.RelayGoogle(ctx, x, g, now)
		if err != nil {
			return "", now, now, err
		}
		access, life, err := t.pusher.GoogleToken(ctx, g.TokenURI, jwt)
		end := now.Add(life)
		return access, end.Add(-renewBefore), end.Add(-lastUse), err
	})
}

// Drop forgets a refused token: the next push makes another.
func (t *Tokens) Drop(platform string) {
	if platform == "apns" {
		t.apns.drop()
	} else {
		t.google.drop()
	}
}
