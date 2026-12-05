package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// errGone: the device's token is no longer valid (the app removed, the
// token replaced): its record goes.
var errGone = errors.New("push token gone")

// errAuth: the provider token was refused: it is made again next time.
var errAuth = errors.New("provider token refused")

// Pusher sends the wake-up pushes. The endpoints are fields for tests.
type Pusher struct {
	HTTP       *http.Client
	APNsProd   string // https://api.push.apple.com
	APNsDev    string // https://api.sandbox.push.apple.com
	FCMBase    string // https://fcm.googleapis.com
	Topic      string // the app's bundle id (the VoIP topic is Topic+".voip")
	GoogleProj string
}

func newPusher(topic, project string) *Pusher {
	return &Pusher{HTTP: &http.Client{Timeout: 15 * time.Second},
		APNsProd: "https://api.push.apple.com", APNsDev: "https://api.sandbox.push.apple.com",
		FCMBase: "https://fcm.googleapis.com", Topic: topic, GoogleProj: project}
}

// APNs sends a VoIP push to token with data (opaque to the relay: the
// caller encrypted it for the device). jwt is the provider token.
func (p *Pusher) APNs(ctx context.Context, jwt, token string, sandbox bool, data string) error {
	base := p.APNsProd
	if sandbox {
		base = p.APNsDev
	}
	body, _ := json.Marshal(map[string]any{"aps": map[string]any{}, "say": data})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+url.PathEscape(token), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", p.Topic+".voip")
	req.Header.Set("apns-push-type", "voip")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", "0") // a call: now or never
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var why struct{ Reason string }
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&why)
	switch {
	case resp.StatusCode == http.StatusGone || why.Reason == "BadDeviceToken" || why.Reason == "Unregistered":
		return errGone
	case resp.StatusCode == http.StatusForbidden && strings.Contains(why.Reason, "ProviderToken"):
		return errAuth
	}
	return fmt.Errorf("APNs: %d %s", resp.StatusCode, why.Reason)
}

// GoogleToken exchanges a signed JWT for an FCM access token, and its life.
func (p *Pusher) GoogleToken(ctx context.Context, tokenURI, jwt string) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return "", 0, fmt.Errorf("Google token: %d %s", resp.StatusCode, out.Error)
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

// FCM sends a high-priority data message to token.
func (p *Pusher) FCM(ctx context.Context, access, token, data string) error {
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"token":   token,
		"data":    map[string]string{"say": data},
		"android": map[string]any{"priority": "HIGH", "ttl": "0s"},
	}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.FCMBase+"/v1/projects/"+url.PathEscape(p.GoogleProj)+"/messages:send", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "Bearer "+access)
	req.Header.Set("content-type", "application/json")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode == http.StatusNotFound || bytes.Contains(b, []byte("UNREGISTERED")):
		return errGone
	case resp.StatusCode == http.StatusUnauthorized:
		return errAuth
	}
	return fmt.Errorf("FCM: %d %s", resp.StatusCode, b)
}
