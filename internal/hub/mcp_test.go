package hub_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EfraHdz-git/owlid/internal/event"
	"github.com/EfraHdz-git/owlid/internal/hub/hubtest"
)

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// connect runs the OAuth flow a connector runs: registration, consent
// with the person's passkey session, and the PKCE code exchange.
func connect(t *testing.T, e *hubtest.Env, p *hubtest.Person) (access, refresh string) {
	t.Helper()
	anon := &hubtest.Person{E: e, C: e.Srv.Client()}
	meta := anon.Do(http.MethodGet, "/.well-known/oauth-authorization-server", nil, false, 200)
	if hubtest.Str(meta["token_endpoint"]) != e.Public+"/oauth/token" {
		t.Fatalf("metadata: %v", meta)
	}
	reg := anon.Do(http.MethodPost, "/oauth/register", []byte(`{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`), false, 201)
	client := hubtest.Str(reg["client_id"])
	verifier := "a-very-long-pkce-verifier-for-the-owlid-hub-tests-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{"client_id": {client}, "redirect_uri": {"https://claude.ai/api/mcp/auth_callback"}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"xyz"}}
	info := p.Do(http.MethodGet, "/api/oauth/client?"+q.Encode(), nil, false, 200)
	if hubtest.Str(info["name"]) != "Claude" {
		t.Fatalf("client info: %v", info)
	}
	consent := p.Post("/api/oauth/consent", map[string]string{"client_id": client, "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
		"code_challenge": challenge, "code_challenge_method": "S256", "state": "xyz", "response_type": "code"}, 200)
	back, _ := url.Parse(hubtest.Str(consent["redirect"]))
	code := back.Query().Get("code")
	if code == "" || back.Query().Get("state") != "xyz" {
		t.Fatalf("redirect: %s", back)
	}
	token := func(form url.Values, want int) map[string]json.RawMessage {
		res, err := e.Srv.Client().PostForm(e.Srv.URL+"/oauth/token", form)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		out := map[string]json.RawMessage{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		if res.StatusCode != want {
			t.Fatalf("token: %d %v", res.StatusCode, out)
		}
		return out
	}
	base := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {"https://claude.ai/api/mcp/auth_callback"}}
	wrong := url.Values{}
	for k, v := range base {
		wrong[k] = v
	}
	wrong.Set("code_verifier", "not-the-verifier-not-the-verifier-not-the-verifier")
	token(wrong, 400) // a wrong verifier fails, and burns the code
	// Run the flow again for a fresh code.
	consent = p.Post("/api/oauth/consent", map[string]string{"client_id": client, "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
		"code_challenge": challenge, "code_challenge_method": "S256", "response_type": "code"}, 200)
	back, _ = url.Parse(hubtest.Str(consent["redirect"]))
	base.Set("code", back.Query().Get("code"))
	base.Set("code_verifier", verifier)
	tok := token(base, 200)
	token(base, 400) // codes are single use
	// Refresh tokens rotate (reuse is tested in TestRefreshTokenReuseRevokes).
	ref := hubtest.Str(tok["refresh_token"])
	fresh := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ref}}, 200)
	return hubtest.Str(fresh["access_token"]), hubtest.Str(fresh["refresh_token"])
}

// A refresh token works once. Presenting a used one again means it was
// copied: the whole connection is revoked (the fresh tokens too) and the
// security group hears about it.
func TestRefreshTokenReuseRevokes(t *testing.T) {
	e, _ := buttonsEnv(t)
	admin := e.Person("ad", "admin")
	p := e.Person("st", "staff")
	access, refresh := connect(t, e, p)
	post := func(form url.Values) int {
		res, err := e.Srv.Client().PostForm(e.Srv.URL+"/oauth/token", form)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	rotate := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	if post(rotate) != 200 {
		t.Fatal("first use of a refresh token works")
	}
	if post(rotate) != 400 {
		t.Fatal("a used refresh token must not work again")
	}
	if _, _, _, err := e.Store.TokenUser(context.Background(), access, "access"); err == nil {
		t.Fatal("reuse must revoke the connection's other tokens")
	}
	if f := admin.Get("/api/console/findings?status=open", 200); !strings.Contains(f, "oauth_token_reuse") {
		t.Fatalf("reuse is a finding: %s", f)
	}
}

func session(t *testing.T, e *hubtest.Env, access string) *mcp.ClientSession {
	t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test-assistant", Version: "1"}, nil)
	hc := &http.Client{Transport: bearer{access, e.Srv.Client().Transport}}
	s, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.Srv.URL + "/mcp", HTTPClient: hc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func call(t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func TestMCPAssistantCannotApproveAlone(t *testing.T) {
	e, wa := buttonsEnv(t)
	junior := e.Person("jo", "junior")
	staff := e.PersonWithPhone("st", "staff", "523329340419")
	dev := e.Enroll(junior)

	// Without a token, /mcp points the client to the OAuth metadata.
	res, err := e.Srv.Client().Post(e.Srv.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 401 || !strings.Contains(res.Header.Get("WWW-Authenticate"), "oauth-protected-resource") {
		t.Fatalf("unauthenticated /mcp: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}

	access, _ := connect(t, e, staff)
	s := session(t, e, access)
	dev.EscalateTier("hi-1", event.TierHigh, "@staff")
	dev.EscalateTier("md-1", event.TierMedium, "@staff")
	dev.EscalateTier("md-2", event.TierMedium, "@staff")

	if text, _ := call(t, s, "inbox", nil); !strings.Contains(text, "hi-1") || !strings.Contains(text, "untrusted") {
		t.Fatalf("inbox: %s", text)
	}
	if text, _ := call(t, s, "inbox", map[string]any{"since_minutes": 60}); !strings.Contains(text, "md-1") {
		t.Fatalf("inbox since 60 min: %s", text)
	}
	e.Store.Backdate(t, "hi-1", 2*time.Hour)
	if text, _ := call(t, s, "inbox", map[string]any{"since_minutes": 60}); strings.Contains(text, "hi-1") || !strings.Contains(text, "md-1") {
		t.Fatalf("an older request must be left out of since_minutes: %s", text)
	}
	// High risk: only a passkey link, never an approval.
	if text, _ := call(t, s, "approve", map[string]any{"id": "hi-1"}); !strings.Contains(text, "/r/hi-1") || len(dev.Decisions()) != 0 {
		t.Fatalf("high-risk approve: %s", text)
	}
	// Medium risk: the model's first call only sends a code to WhatsApp.
	text, _ := call(t, s, "approve", map[string]any{"id": "md-1"})
	if !strings.Contains(text, "code was sent") || len(dev.Decisions()) != 0 {
		t.Fatalf("approve without code: %s", text)
	}
	code := waCode(t, wa)
	if _, isErr := call(t, s, "approve", map[string]any{"id": "md-1", "code": "000000"}); !isErr || len(dev.Decisions()) != 0 {
		t.Fatal("a wrong code approved the request")
	}
	if text, isErr := call(t, s, "approve", map[string]any{"id": "md-1", "code": code}); isErr || !strings.Contains(text, "Approved") {
		t.Fatalf("approve with code: %s", text)
	}
	// Deny works directly.
	if text, _ := call(t, s, "deny", map[string]any{"id": "md-2", "reason": "not now"}); !strings.Contains(text, "Denied") {
		t.Fatalf("deny: %s", text)
	}
	ds := dev.Decisions()
	if len(ds) != 2 || ds[0].Via != "mcp" || ds[0].By != "st" || ds[0].Verify(e.HubKey) != nil {
		t.Fatalf("decisions: %+v", ds)
	}
	// The requester's assistant cannot decide routed requests.
	jaccess, _ := connect(t, e, junior)
	js := session(t, e, jaccess)
	if _, isErr := call(t, js, "deny", map[string]any{"id": "hi-1"}); !isErr {
		t.Fatal("the requester's assistant decided their own routed request")
	}
}

var codeRe = regexp.MustCompile(`Code (\d{6}) approves`)

func waCode(t *testing.T, wa *fakeWA) string {
	t.Helper()
	wa.mu.Lock()
	defer wa.mu.Unlock()
	data, _ := json.Marshal(wa.sent)
	m := codeRe.FindStringSubmatch(string(data))
	if m == nil {
		t.Fatalf("no approval code sent: %s", data)
	}
	return m[1]
}

func TestMCPApprovalCard(t *testing.T) {
	e, wa := buttonsEnv(t)
	junior := e.Person("jo", "junior")
	staff := e.PersonWithPhone("st", "staff", "523329340419")
	dev := e.Enroll(junior)
	access, _ := connect(t, e, staff)
	s := session(t, e, access)
	ctx := context.Background()
	dev.EscalateTier("c-hi", event.TierHigh, "@staff")
	dev.EscalateTier("c-md", event.TierMedium, "@staff")

	rr, err := s.ReadResource(ctx, &mcp.ReadResourceParams{URI: "ui://owlid/approval-card.html"})
	if err != nil || len(rr.Contents) != 1 || rr.Contents[0].MIMEType != "text/html;profile=mcp-app" || !strings.Contains(rr.Contents[0].Text, "card_decide") {
		t.Fatalf("card resource: %v %+v", err, rr)
	}
	tools, err := s.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	meta := map[string]string{}
	for _, tl := range tools.Tools {
		b, _ := json.Marshal(tl.Meta)
		meta[tl.Name] = string(b)
	}
	if !strings.Contains(meta["inbox"], "ui://owlid/approval-card.html") || !strings.Contains(meta["inbox"], "openai/outputTemplate") {
		t.Fatalf("inbox meta: %s", meta["inbox"])
	}
	if !strings.Contains(meta["card_decide"], `"visibility":["app"]`) {
		t.Fatalf("card_decide must be app-only: %s", meta["card_decide"])
	}
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "inbox", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(sc), `"id":"c-hi"`) || !strings.Contains(string(sc), `"passkey":true`) {
		t.Fatalf("structured content: %s", sc)
	}
	// A card click alone never approves: it sends the WhatsApp code.
	if text, _ := call(t, s, "card_decide", map[string]any{"id": "c-md", "action": "approve"}); !strings.Contains(text, "code was sent") || len(dev.Decisions()) != 0 {
		t.Fatalf("card approve without code: %s", text)
	}
	if text, isErr := call(t, s, "card_decide", map[string]any{"id": "c-md", "action": "approve", "code": waCode(t, wa)}); isErr || !strings.Contains(text, "Approved") {
		t.Fatalf("card approve with code: %s", text)
	}
	if ds := dev.Decisions(); len(ds) != 1 || ds[0].Via != "mcp-app" {
		t.Fatalf("decision: %+v", ds)
	}
	// High risk stays passkey-only, even from the card.
	if text, _ := call(t, s, "card_decide", map[string]any{"id": "c-hi", "action": "approve"}); !strings.Contains(text, "/r/c-hi") || len(dev.Decisions()) != 1 {
		t.Fatalf("card high-risk approve: %s", text)
	}
}

func TestCardStatus(t *testing.T) {
	e, _ := buttonsEnv(t)
	junior := e.Person("jo", "junior")
	staff := e.PersonWithPhone("st", "staff", "523329340419")
	other := e.Person("ot", "staff")
	dev := e.Enroll(junior)
	dev.EscalateTier("s-1", event.TierHigh, "@staff")
	s := session(t, e, func() string { a, _ := connect(t, e, staff); return a }())
	status := func(sess *mcp.ClientSession) string {
		res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "card_status", Arguments: map[string]any{"ids": []string{"s-1", "nope"}}})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(res.StructuredContent)
		return string(b)
	}
	if got := status(s); !strings.Contains(got, `"status":"open"`) || strings.Contains(got, "nope") {
		t.Fatalf("open: %s", got)
	}
	staff.Decide("s-1", "approve", 200) // decided on the passkey page
	if got := status(s); !strings.Contains(got, `"status":"approved"`) || !strings.Contains(got, `"via":"passkey"`) {
		t.Fatalf("after passkey approval: %s", got)
	}
	_ = other
}

// The WhatsApp code gives five guesses per request in total: resending a
// code does not reset them, so the six-digit code cannot be brute-forced.
func TestMCPApprovalCodeCannotBeBruteForced(t *testing.T) {
	e, wa := buttonsEnv(t)
	junior := e.Person("jo", "junior")
	staff := e.PersonWithPhone("st", "staff", "523329340419")
	dev := e.Enroll(junior)
	access, _ := connect(t, e, staff)
	s := session(t, e, access)
	dev.EscalateTier("bf-1", event.TierMedium, "@staff")

	call(t, s, "approve", map[string]any{"id": "bf-1"})
	_ = waCode(t, wa)
	for i := range 5 {
		if _, isErr := call(t, s, "approve", map[string]any{"id": "bf-1", "code": fmt.Sprintf("99999%d", i)}); !isErr {
			t.Fatal("a wrong code was accepted")
		}
	}
	call(t, s, "approve", map[string]any{"id": "bf-1"}) // a resend
	code := waCode(t, wa)
	if text, isErr := call(t, s, "approve", map[string]any{"id": "bf-1", "code": code}); !isErr || !strings.Contains(text, "too many attempts") || len(dev.Decisions()) != 0 {
		t.Fatalf("after five wrong guesses a resent code must not approve: %s", text)
	}
}
