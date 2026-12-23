// Package hubclient connects a daemon to an Owlid hub: `owlid login`
// enrollment, sending escalations (class B, redacted), and a long-poll
// loop that receives signed decisions. The hub never connects inward.
package hubclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/EfraHdz-git/owlid/internal/approval"
	"github.com/EfraHdz-git/owlid/internal/hub"
	"github.com/EfraHdz-git/owlid/internal/trust"
)

// Link is hub.json in the state directory: this device's enrollment.
type Link struct {
	URL      string `json:"url"`
	DeviceID string `json:"device_id"`
	Token    string `json:"token"`
	User     string `json:"user"`    // the hub person who enrolled this device
	HubKey   string `json:"hub_key"` // pinned Ed25519 public key (base64)
}

// File is where the link lives.
func File(stateDir string) string { return filepath.Join(stateDir, "hub.json") }

// Load reads the link; a missing file means not enrolled (nil, nil).
func Load(stateDir string) (*Link, error) {
	data, err := os.ReadFile(File(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l Link
	if err := json.Unmarshal(data, &l); err != nil || l.URL == "" || l.Token == "" || l.HubKey == "" {
		return nil, fmt.Errorf("%s is damaged; run `owlid login` again", File(stateDir))
	}
	stored := l.Token
	if l.Token, err = unsealToken(stored); err != nil {
		return nil, err
	}
	if sealed, err := sealToken(l.Token); err == nil && sealed != stored {
		_ = l.Save(stateDir) // a token written before sealing: seal it now
	}
	return &l, nil
}

// Save writes the link, readable only by the user, with the token sealed
// where the OS offers it (DPAPI on Windows).
func (l *Link) Save(stateDir string) error {
	out := *l
	sealed, err := sealToken(l.Token)
	if err != nil {
		return err
	}
	out.Token = sealed
	data, _ := json.MarshalIndent(out, "", "  ")
	return os.WriteFile(File(stateDir), data, 0o600)
}

// Client talks to the hub for one enrolled device.
type Client struct {
	link    *Link
	key     ed25519.PublicKey
	http    *http.Client
	poll    *http.Client
	hooksMu sync.RWMutex // guards trust, controls and onRoster: set while Run is already going
	trustSt *trust.Store

	settings   settingsCache
	controlsFn func(hub.Controls)  // kill switches from the hub (see OnControls)
	onRosterFn func(int, []string) // a newer team roster was pinned (see OnRosterChange)
}

// OnControls sets what to do with the hub's kill switches, delivered with
// every long poll.
func (c *Client) OnControls(fn func(hub.Controls)) {
	c.hooksMu.Lock()
	defer c.hooksMu.Unlock()
	c.controlsFn = fn
}

func (c *Client) getTrust() *trust.Store {
	c.hooksMu.RLock()
	defer c.hooksMu.RUnlock()
	return c.trustSt
}

func (c *Client) controls() func(hub.Controls) {
	c.hooksMu.RLock()
	defer c.hooksMu.RUnlock()
	return c.controlsFn
}

func (c *Client) onRoster() func(int, []string) {
	c.hooksMu.RLock()
	defer c.hooksMu.RUnlock()
	return c.onRosterFn
}

// New returns a client for an enrolled device.
func New(l *Link) (*Client, error) {
	key, err := base64.StdEncoding.DecodeString(l.HubKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("hub.json: bad hub_key")
	}
	return &Client{link: l, key: key, http: &http.Client{Timeout: 15 * time.Second}, poll: &http.Client{Timeout: 70 * time.Second}}, nil
}

// User is the hub person who owns this device.
func (c *Client) User() string { return c.link.User }

// URL is the hub's public origin.
func (c *Client) URL() string { return c.link.URL }

func (c *Client) call(ctx context.Context, hc *http.Client, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, _ := json.Marshal(in)
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.link.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.link.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&e)
		if res.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("hub: %s (%d): %w", e.Error, res.StatusCode, ErrRevoked)
		}
		return fmt.Errorf("hub: %s (%d)", e.Error, res.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
	}
	return nil
}

// Notify sends an escalation to the hub (approval.Notifier). Only the
// shareable, redacted request leaves the machine.
func (c *Client) Notify(ctx context.Context, r approval.Request) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/requests", outbound(r), nil)
}

// Test checks that the hub accepts this device's token.
func (c *Client) Test(ctx context.Context) error {
	return c.call(ctx, c.http, http.MethodGet, "/device/v1/events?wait=0", nil, nil)
}

// Close tells the hub a request was answered on this machine.
func (c *Client) Close(ctx context.Context, id string) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/requests/"+id+"/close", map[string]string{}, nil)
}

// Park tells the hub this machine stopped waiting for a request: its
// requester is told when it is decided later.
func (c *Client) Park(ctx context.Context, id string) error {
	return c.call(ctx, c.http, http.MethodPost, "/device/v1/requests/"+id+"/park", map[string]string{}, nil)
}

// Run long-polls for decisions until ctx ends. Each decision is verified
// against the pinned hub key before resolve sees it; resolved and refused
// decisions are both acknowledged (a refused one will not become valid).
func (c *Client) Run(ctx context.Context, log *slog.Logger, resolve func(hub.Decision) error) {
	go c.keepRosterFresh(ctx, log)
	backoff := time.Second
	controlsTag := "" // the controls this device last saw: the hub answers at once when they change
	for ctx.Err() == nil {
		var out struct {
			Decisions   []hub.Decision `json:"decisions"`
			Controls    *hub.Controls  `json:"controls"`
			ControlsTag string         `json:"controls_tag"`
		}
		if err := c.call(ctx, c.poll, http.MethodGet, "/device/v1/events?wait=50&controls="+url.QueryEscape(controlsTag), nil, &out); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("hub unreachable; retrying", "err", err, "in", backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		if fn := c.controls(); out.Controls != nil && fn != nil {
			fn(*out.Controls)
		}
		if out.ControlsTag != "" {
			controlsTag = out.ControlsTag
		}
		var ack []string
		for _, d := range out.Decisions {
			switch {
			case d.DeviceID != c.link.DeviceID:
				log.Error("hub sent a decision for another device; ignored", "id", d.RequestID)
			case d.Verify(c.key) != nil:
				log.Error("hub decision has a bad signature; ignored", "id", d.RequestID)
			default:
				if err := resolve(d); err != nil {
					log.Warn("hub decision not applied", "id", d.RequestID, "err", err)
				}
			}
			ack = append(ack, d.RequestID)
		}
		if len(ack) > 0 {
			if err := c.call(ctx, c.http, http.MethodPost, "/device/v1/ack", map[string][]string{"ids": ack}, nil); err != nil {
				log.Warn("hub ack failed", "err", err)
			}
		}
	}
}

// Login enrolls this machine with a hub (device authorization flow): it
// prints a code and link, opens the browser, and waits for the person to
// confirm with their passkey.
func Login(ctx context.Context, hubURL, machine string, out io.Writer, open func(string) error) (*Link, error) {
	hubURL = strings.TrimRight(hubURL, "/")
	if !strings.HasPrefix(hubURL, "https://") && !strings.HasPrefix(hubURL, "http://localhost") && !strings.HasPrefix(hubURL, "http://127.0.0.1") {
		return nil, errors.New("the hub URL must use https")
	}
	hc := &http.Client{Timeout: 15 * time.Second}
	post := func(path string, in, dst any) (int, error) {
		data, _ := json.Marshal(in)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+path, bytes.NewReader(data))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := hc.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = res.Body.Close() }()
		return res.StatusCode, json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(dst)
	}
	var dc struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		URI        string `json:"verification_uri"`
		Complete   string `json:"verification_uri_complete"`
		Interval   int    `json:"interval"`
		Expires    int    `json:"expires_in"`
		Error      string `json:"error"`
	}
	if code, err := post("/device/v1/code", map[string]string{"name": machine}, &dc); err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("hub did not start a login (%d): %v %s", code, err, dc.Error)
	}
	fmt.Fprintf(out, "To connect %s, open %s\nand enter the code: %s\n", machine, dc.URI, dc.UserCode)
	if open != nil {
		_ = open(dc.Complete)
	}
	deadline := time.Now().Add(time.Duration(dc.Expires) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(max(dc.Interval, 2)) * time.Second):
		}
		var tok struct {
			DeviceID string `json:"device_id"`
			Token    string `json:"token"`
			User     string `json:"user"`
			HubKey   string `json:"hub_key"`
			Error    string `json:"error"`
		}
		code, err := post("/device/v1/token", map[string]string{"device_code": dc.DeviceCode}, &tok)
		switch {
		case err == nil && code == http.StatusOK:
			return &Link{URL: hubURL, DeviceID: tok.DeviceID, Token: tok.Token, User: tok.User, HubKey: tok.HubKey}, nil
		case code == http.StatusPreconditionRequired:
			continue
		case err == nil:
			return nil, errors.New("the login was refused or expired")
		}
	}
	return nil, errors.New("the code expired; run `owlid login` again")
}
