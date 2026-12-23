package hub

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"go.yaml.in/yaml/v3"

	"github.com/EfraHdz-git/owlid/internal/config"
	"github.com/EfraHdz-git/owlid/internal/lead"
	"github.com/EfraHdz-git/owlid/internal/tokens"
)

//go:embed web
var webFS embed.FS

// The team console (React + Vite), built by web/console into console/dist
// and committed, so `go install` needs no Node toolchain.
//
//go:embed console/dist
var consoleFS embed.FS

// Config is hub.yaml in the data directory.
type Config struct {
	// URL is the public origin, e.g. https://owlid.codetrend.com. Passkeys
	// are bound to its host name.
	URL  string `yaml:"url"`
	Addr string `yaml:"addr,omitempty"` // listen address, default 127.0.0.1:5095
	// WhatsApp notifies approvers (recipients come from each person's phone).
	WhatsApp *config.WhatsApp `yaml:"whatsapp,omitempty"`
	// Buttons enables Approve/Deny buttons in WhatsApp (see whatsapp.go).
	Buttons *Buttons `yaml:"whatsapp_buttons,omitempty"`
	// ClaudeAPI overrides the Anthropic API base for routine triggers (tests).
	ClaudeAPI string `yaml:"claude_api,omitempty"`
	// AllowPrivateWebhooks lets event callbacks reach private addresses and
	// plain http (tests only; never read from hub.yaml).
	AllowPrivateWebhooks bool `yaml:"-"`
	// LeadJudge replaces the Bedrock lead agent (tests).
	LeadJudge lead.Judge `yaml:"-"`
	// Prices overrides or adds model prices for token costs (US dollars per
	// million tokens), for a negotiated rate or a model not in the table.
	Prices tokens.Prices `yaml:"prices,omitempty"`
}

// LoadConfig reads hub.yaml from dir.
func LoadConfig(dir string) (*Config, error) {
	data, err := os.ReadFile(filepath.Join(dir, "hub.yaml"))
	if err != nil {
		return nil, fmt.Errorf("hub.yaml: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("hub.yaml: %w", err)
	}
	if c.Addr == "" {
		c.Addr = "127.0.0.1:5095"
	}
	if _, err := url.Parse(c.URL); err != nil || !strings.HasPrefix(c.URL, "http") {
		return nil, errors.New("hub.yaml: url must be the public origin, e.g. https://owlid.example.com")
	}
	c.URL = strings.TrimRight(c.URL, "/")
	return &c, nil
}

// Server is the hub.
type Server struct {
	cfg    *Config
	store  *Store
	signer *Signer
	wa     *webauthn.WebAuthn
	log    *slog.Logger
	cer    *ceremonies
	limit  *limiter
	notify func(context.Context, *Request) // tells approvers; replaceable in tests
	hooks  *http.Client                    // MCP Events webhook delivery (public addresses only)

	mu      sync.Mutex
	waiters map[string][]chan struct{} // device id -> long polls to wake
}

// New prepares a hub from its data directory.
func New(cfg *Config, store *Store, signer *Signer, log *slog.Logger) (*Server, error) {
	u, _ := url.Parse(cfg.URL)
	wa, err := webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: "Owlid", RPOrigins: []string{cfg.URL}})
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, store: store, signer: signer, wa: wa, log: log, cer: newCeremonies(), limit: newLimiter(), waiters: map[string][]chan struct{}{}}
	s.notify = s.notifyApprovers
	s.hooks = webhookClient(cfg.AllowPrivateWebhooks)
	return s, nil
}

// Handler is the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))
	page := func(w http.ResponseWriter, r *http.Request) { // client-side routes
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		files.ServeHTTP(w, r2)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", files))
	consoleDist, _ := fs.Sub(consoleFS, "console/dist")
	consoleFiles := http.StripPrefix("/console/", http.FileServer(http.FS(consoleDist)))
	mux.HandleFunc("GET /console", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/console/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /console/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/console/assets/") {
			consoleFiles.ServeHTTP(w, r)
			return
		}
		http.ServeFileFS(w, r, consoleDist, "index.html") // client-side routes
	})
	for _, p := range []string{"GET /{$}", "GET /r/{id}", "GET /device", "GET /invite/{token}", "GET /login", "GET /devices", "GET /team", "GET /oauth/authorize"} {
		mux.HandleFunc(p, page)
	}
	// Icons at the paths favicon fetchers look for (chat apps show them for the connector).
	for _, f := range []string{"favicon.ico", "apple-touch-icon.png"} {
		mux.HandleFunc("GET /"+f, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=86400")
			http.ServeFileFS(w, r, static, f)
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, map[string]string{"status": "ok"}) })

	// Browser API (passkey session cookie, same-origin only).
	web := http.NewServeMux()
	web.HandleFunc("POST /api/register/begin", s.registerBegin)
	web.HandleFunc("POST /api/register/finish", s.registerFinish)
	web.HandleFunc("POST /api/login/begin", s.loginBegin)
	web.HandleFunc("POST /api/login/finish", s.loginFinish)
	web.HandleFunc("POST /api/logout", s.logout)
	web.HandleFunc("GET /api/me", s.me)
	web.HandleFunc("GET /api/inbox", s.inbox)
	web.HandleFunc("GET /api/requests/{id}", s.request)
	web.HandleFunc("POST /api/requests/{id}/answer", s.answer)
	web.HandleFunc("POST /api/requests/{id}/decide/begin", s.decideBegin)
	web.HandleFunc("POST /api/requests/{id}/decide/finish", s.decideFinish)
	web.HandleFunc("GET /api/device-codes/{code}", s.deviceCodeInfo)
	web.HandleFunc("POST /api/device-codes/{code}", s.deviceCodeAnswer)
	web.HandleFunc("GET /api/devices", s.devices)
	web.HandleFunc("GET /api/roster", s.rosterStatus)
	web.HandleFunc("GET /api/console/overview", s.consoleOverview)
	web.HandleFunc("GET /api/console/requests", s.consoleRequests)
	web.HandleFunc("GET /api/console/devices", s.consoleDevices)
	web.HandleFunc("DELETE /api/console/devices/{id}", s.consoleRevokeDevice)
	web.HandleFunc("GET /api/console/people", s.consolePeople)
	web.HandleFunc("POST /api/console/people", s.consoleAddPerson)
	web.HandleFunc("POST /api/console/people/{name}/role", s.consoleSetRole)
	web.HandleFunc("POST /api/console/people/{name}/invite", s.consoleInvite)
	web.HandleFunc("POST /api/console/people/{name}/remove", s.consoleRemovePerson)
	web.HandleFunc("GET /api/console/policy", s.consolePolicy)
	web.HandleFunc("GET /api/console/lead", s.consoleLead)
	web.HandleFunc("POST /api/console/lead", s.consoleSetLead)
	web.HandleFunc("POST /api/console/lead/canaries", s.consoleRunCanaries)
	web.HandleFunc("GET /api/console/lead/spotchecks", s.consoleSpotChecks)
	web.HandleFunc("POST /api/console/lead/spotchecks/{id}", s.consoleSpotChecks)
	web.HandleFunc("GET /api/console/findings", s.consoleFindings)
	web.HandleFunc("GET /api/console/hunts", s.consoleHunts)
	web.HandleFunc("GET /api/console/containment", s.consoleContainment)
	web.HandleFunc("GET /api/console/leases", s.consoleLeases)
	web.HandleFunc("GET /api/console/channels", s.consoleChannels)
	web.HandleFunc("POST /api/console/channels", s.consoleSaveChannel)
	web.HandleFunc("DELETE /api/console/channels/{id}", s.consoleDeleteChannel)
	web.HandleFunc("POST /api/console/channels/{id}/test", s.consoleTestChannel)
	web.HandleFunc("POST /api/console/devices/{id}/stop", s.consoleStopDevice)
	web.HandleFunc("POST /api/console/devices/{id}/resume", s.consoleStopDevice)
	web.HandleFunc("POST /api/console/stop-all", s.consoleStopAll)
	web.HandleFunc("POST /api/console/resume-all", s.consoleStopAll)
	web.HandleFunc("POST /api/console/hunts", s.consoleHunts)
	web.HandleFunc("GET /api/console/reports", s.consoleReport)
	web.HandleFunc("GET /api/console/tokens", s.consoleTokens)
	web.HandleFunc("GET /api/console/export", s.consoleExport)
	web.HandleFunc("GET /api/console/otel", s.consoleOTel)
	web.HandleFunc("GET /api/console/profiles", s.consoleProfiles)
	web.HandleFunc("POST /api/console/profiles/{role}/publish/begin", s.consoleProfileBegin)
	web.HandleFunc("POST /api/console/profiles/{role}/publish/finish", s.consoleProfileFinish)
	web.HandleFunc("POST /api/console/otel", s.consoleSetOTel)
	web.HandleFunc("POST /api/console/reports", s.consoleSetReports)
	web.HandleFunc("POST /api/console/me/availability", s.consoleAvailability)
	web.HandleFunc("POST /api/console/findings/{id}/resolve", s.consoleResolveFinding)
	web.HandleFunc("GET /api/console/notifications", s.consoleNotifications)
	web.HandleFunc("GET /api/console/bundles", s.consoleBundles)
	web.HandleFunc("POST /api/console/bundles", s.consoleSuggestBundle)
	web.HandleFunc("POST /api/console/bundles/{name}/publish/begin", s.consolePublishBegin)
	web.HandleFunc("POST /api/console/bundles/{name}/publish/finish", s.consolePublishFinish)
	web.HandleFunc("POST /api/console/bundles/{name}/reject", s.consoleBundleStatus(CatalogRejected))
	web.HandleFunc("POST /api/console/bundles/{name}/remove", s.consoleBundleStatus(CatalogRemoved))
	web.HandleFunc("GET /api/console/agents", s.consoleAgents)
	web.HandleFunc("POST /api/console/agents/{gateway}/{id}/suspend", s.consoleSuspendAgent(true))
	web.HandleFunc("POST /api/console/agents/{gateway}/{id}/resume", s.consoleSuspendAgent(false))
	web.HandleFunc("GET /api/console/catalog", s.consoleCatalog)
	web.HandleFunc("POST /api/console/catalog", s.consoleSubmit)
	web.HandleFunc("POST /api/console/catalog/{name}/discover", s.consoleDiscover)
	web.HandleFunc("POST /api/console/catalog/{name}/approve", s.consoleApprove)
	web.HandleFunc("POST /api/console/catalog/{name}/reject", s.consoleCatalogStatus(CatalogRejected))
	web.HandleFunc("POST /api/console/catalog/{name}/remove", s.consoleCatalogStatus(CatalogRemoved))
	web.HandleFunc("POST /api/console/catalog/{name}/secret", s.consoleSharedSecret)
	web.HandleFunc("POST /api/console/catalog/{name}/credential", s.consoleMyCredential)
	web.HandleFunc("POST /api/console/notifications", s.consoleSetNotifications)
	web.HandleFunc("POST /api/console/notifications/test", s.consoleTestWebhook)
	web.HandleFunc("POST /api/console/people/{name}/claude", s.consolePersonClaude)
	web.HandleFunc("GET /api/oauth/client", s.oauthClientInfo)
	web.HandleFunc("POST /api/oauth/consent", s.oauthConsent)
	web.HandleFunc("POST /api/roster/sign/begin", s.rosterSignBegin)
	web.HandleFunc("POST /api/roster/sign/finish", s.rosterSignFinish)
	web.HandleFunc("DELETE /api/devices/{id}", s.revokeDevice)
	mux.Handle("/api/", s.sameOrigin(web))

	// Daemon API (device bearer token; no cookies).
	mux.HandleFunc("POST /device/v1/code", s.deviceCode)
	mux.HandleFunc("POST /device/v1/token", s.deviceToken)
	mux.Handle("POST /device/v1/requests", s.deviceAuth(s.deviceRequest))
	mux.Handle("POST /device/v1/requests/{id}/close", s.deviceAuth(s.deviceClose))
	mux.Handle("POST /device/v1/requests/{id}/park", s.deviceAuth(s.devicePark))
	mux.Handle("GET /device/v1/events", s.deviceAuth(s.deviceEvents))
	mux.Handle("POST /device/v1/ack", s.deviceAuth(s.deviceAck))
	mux.Handle("GET /device/v1/roster", s.deviceAuth(s.deviceRoster))
	mux.Handle("GET /device/v1/roster/draft", s.deviceAuth(s.deviceRosterDraft))
	mux.Handle("POST /device/v1/roster/sign", s.deviceAuth(s.deviceRosterSign))
	mux.Handle("GET /device/v1/settings", s.deviceAuth(s.deviceSettings))
	mux.Handle("POST /device/v1/signals", s.deviceAuth(s.deviceSignals))
	mux.Handle("POST /device/v1/usage", s.deviceAuth(s.deviceUsage))
	mux.Handle("POST /device/v1/tokens", s.deviceAuth(s.deviceTokens))
	mux.Handle("GET /device/v1/profile", s.deviceAuth(s.deviceProfile))
	mux.Handle("POST /device/v1/posture", s.deviceAuth(s.devicePosture))
	mux.Handle("GET /device/v1/catalog", s.deviceAuth(s.deviceCatalog))
	mux.Handle("POST /device/v1/agents", s.deviceAuth(s.deviceAgents))
	mux.Handle("POST /device/v1/credentials", s.deviceAuth(s.deviceLease))
	mux.Handle("GET /device/v1/context", s.deviceAuth(s.deviceContext))
	mux.Handle("POST /device/v1/audit/key", s.deviceAuth(s.deviceAuditKey))
	mux.Handle("GET /device/v1/audit/head", s.deviceAuth(s.deviceAuditHead))
	mux.Handle("POST /device/v1/audit", s.deviceAuth(s.deviceAuditAppend))

	// MCP for AI assistants, behind OAuth 2.1 (this hub is its own authorization server).
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.asMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.resourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.resourceMetadata)
	mux.HandleFunc("POST /oauth/register", s.oauthRegister)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.Handle("/mcp", s.mcpHandler())

	// WhatsApp button taps, forwarded by the number's webhook (HMAC-signed).
	mux.HandleFunc("POST /whatsapp/v1/relay", s.whatsappRelay)
	return securityHeaders(mux)
}

// Serve listens until ctx ends, purging expired rows hourly.
func (s *Server) Serve(ctx context.Context) error {
	l, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		rt := time.NewTicker(time.Minute)
		defer rt.Stop()
		for {
			select {
			case <-ctx.Done():
				shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = srv.Shutdown(shut)
				cancel()
				return
			case <-t.C:
				s.store.Purge(ctx)
			case <-rt.C:
				s.Remind(ctx)
				s.Fallbacks(ctx)
				s.LeadCanaries(ctx)
				s.Hunts(ctx)
				s.SpotChecks(ctx)
				s.WeeklyReport(ctx)
				s.CoverageGaps(ctx)
			}
		}
	}()
	s.log.Info("owlid hub listening", "addr", s.cfg.Addr, "url", s.cfg.URL)
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// sameOrigin rejects cross-site browser requests to the cookie API: state
// changes need an Origin equal to the hub's (SameSite=Strict cookies are
// the first line; this is the second).
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Header.Get("Origin") != s.cfg.URL {
			fail(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	return decodeMax(r, v, 64<<10)
}

// decodeMax decodes a JSON body of at most limit bytes.
func decodeMax(r *http.Request, v any, limit int64) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, limit)).Decode(v)
}

// wake releases every long poll waiting for deviceID.
func (s *Server) wake(deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.waiters[deviceID] {
		close(c)
	}
	delete(s.waiters, deviceID)
}

func (s *Server) waitFor(deviceID string) chan struct{} {
	c := make(chan struct{})
	s.mu.Lock()
	s.waiters[deviceID] = append(s.waiters[deviceID], c)
	s.mu.Unlock()
	return c
}

// limiter is a small fixed-window rate limiter keyed by client and route,
// for the unauthenticated endpoints.
type limiter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func newLimiter() *limiter { return &limiter{m: map[string]*window{}} }

// allow permits n requests per minute per key.
func (l *limiter) allow(key string, n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 10000 {
		l.m = map[string]*window{}
	}
	w := l.m[key]
	if w == nil || now.Sub(w.start) > time.Minute {
		w = &window{start: now}
		l.m[key] = w
	}
	w.n++
	return w.n <= n
}

// clientIP is the address nginx reports (the hub listens on loopback).
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}
