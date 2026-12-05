package hub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Webhook delivery for MCP Events (Standard Webhooks signatures), with a
// guard against server-side request forgery: callbacks must be https and
// must not resolve to private, loopback or link-local addresses; redirects
// are never followed.

const maxEventBody = 256 << 10

// decodeSecret validates a "whsec_<base64>" secret (24 to 64 bytes).
func decodeSecret(s string) ([]byte, error) {
	raw, ok := strings.CutPrefix(s, "whsec_")
	if !ok {
		return nil, errors.New("secret must start with whsec_")
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("secret is not base64")
	}
	if len(key) < 24 || len(key) > 64 {
		return nil, errors.New("secret must decode to 24-64 bytes")
	}
	return key, nil
}

// signWebhook returns the webhook-signature header value for one or more
// secrets (space-separated during rotation).
func signWebhook(secrets []string, id, ts string, body []byte) string {
	var sigs []string
	for _, s := range secrets {
		key, err := decodeSecret(s)
		if err != nil {
			continue
		}
		m := hmac.New(sha256.New, key)
		m.Write([]byte(id + "." + ts + "."))
		m.Write(body)
		sigs = append(sigs, "v1,"+base64.StdEncoding.EncodeToString(m.Sum(nil)))
	}
	return strings.Join(sigs, " ")
}

// publicOnly refuses connections to non-public addresses (checked on the
// resolved IP at dial time, so DNS rebinding cannot slip past).
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || inReserved(ip) {
		return fmt.Errorf("callback address %s is not public", host)
	}
	return nil
}

// reserved are ranges the standard library's checks leave out: carrier-grade
// NAT (often internal in clouds), benchmarking, IETF protocol assignments,
// and NAT64 (which can map to private IPv4).
var reserved = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "64:ff9b::/96", "64:ff9b:1::/48"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func inReserved(ip net.IP) bool {
	for _, n := range reserved {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// webhookClient builds the delivery client; allowPrivate is for tests.
func webhookClient(allowPrivate bool) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if !allowPrivate {
		d.Control = publicOnly
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func validCallback(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("delivery.url is not a valid URL")
	}
	if u.Scheme != "https" && (!allowHTTP || u.Scheme != "http") {
		return errors.New("delivery.url must be https")
	}
	return nil
}

// postSigned sends one signed webhook and returns the HTTP status.
func (s *Server) postSigned(ctx context.Context, url, subID, msgID string, secrets []string, body []byte) (int, []byte, error) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", msgID)
	req.Header.Set("webhook-timestamp", ts)
	req.Header.Set("webhook-signature", signWebhook(secrets, msgID, ts, body))
	if subID != "" {
		req.Header.Set("X-MCP-Subscription-Id", subID)
	}
	res, err := s.hooks.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(http.MaxBytesReader(nil, res.Body, 64<<10))
	return res.StatusCode, buf.Bytes(), nil
}

// deliver sends one event with bounded retries (same eventId, fresh
// timestamp and signature per attempt). 410 drops the subscription; 413
// and other 4xx are not retried.
func (s *Server) deliver(ctx context.Context, sub *subscription, body []byte, eventID string) {
	backoff := time.Second
	for attempt := 1; attempt <= 4; attempt++ {
		status, _, err := s.postSigned(ctx, sub.URL, sub.ID, eventID, sub.secrets(), body)
		switch {
		case err == nil && status >= 200 && status < 300:
			s.log.Info("event delivered", "subscription", sub.ID, "event", eventID)
			return
		case status == http.StatusGone:
			s.log.Info("subscriber gone; subscription removed", "subscription", sub.ID)
			_ = s.store.deleteSubscription(ctx, sub.ID)
			return
		case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
			s.log.Warn("event refused by subscriber", "subscription", sub.ID, "status", status)
			return
		}
		s.log.Warn("event delivery failed; retrying", "subscription", sub.ID, "attempt", attempt, "status", status, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 4
	}
}
