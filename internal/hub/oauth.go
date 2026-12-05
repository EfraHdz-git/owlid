package hub

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// OAuth 2.1 authorization server for MCP clients (claude.ai, ChatGPT and
// others): RFC 8414 metadata, RFC 9728 protected-resource metadata, RFC 7591
// dynamic client registration, authorization code with PKCE (S256 only),
// and rotating refresh tokens. People consent with their passkey session.
// Tokens are opaque and stored hashed.

const (
	oauthScope     = "owlid"
	accessTTL      = time.Hour
	refreshTTL     = 30 * 24 * time.Hour
	codeTTL        = 10 * time.Minute
	oauthSchemaSQL = `
CREATE TABLE IF NOT EXISTS oauth_clients (id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_codes (code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_tokens (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL,
  user_id TEXT NOT NULL, expires INTEGER NOT NULL);
`
)

// OAuthClient is a registered MCP client.
type OAuthClient struct {
	ID           string   `json:"client_id"`
	Name         string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

func (s *Store) oauthClient(ctx context.Context, id string) (*OAuthClient, error) {
	var c OAuthClient
	var uris string
	err := s.db.QueryRowContext(ctx, `SELECT id,name,redirect_uris FROM oauth_clients WHERE id=?`, id).Scan(&c.ID, &c.Name, &uris)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(uris), &c.RedirectURIs)
	return &c, nil
}

// issueTokens creates an access and a refresh token for a person and client.
func (s *Store) issueTokens(ctx context.Context, clientID, userID string) (access, refresh string, err error) {
	access, ah := Secret()
	refresh, rh := Secret()
	now := s.now()
	for _, t := range [][3]any{{ah, "access", now.Add(accessTTL).Unix()}, {rh, "refresh", now.Add(refreshTTL).Unix()}} {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO oauth_tokens (token_hash,kind,client_id,user_id,expires) VALUES (?,?,?,?,?)`,
			t[0], t[1], clientID, userID, t[2]); err != nil {
			return "", "", err
		}
	}
	return access, refresh, nil
}

// TokenUser resolves an unexpired token of a kind.
func (s *Store) TokenUser(ctx context.Context, token, kind string) (userID, clientID string, expires time.Time, err error) {
	var exp int64
	err = s.db.QueryRowContext(ctx, `SELECT user_id, client_id, expires FROM oauth_tokens WHERE token_hash=? AND kind=? AND expires>?`,
		HashSecret(token), kind, s.now().Unix()).Scan(&userID, &clientID, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", time.Time{}, ErrNotFound
	}
	return userID, clientID, time.Unix(exp, 0), err
}

// --- metadata ---

func (s *Server) asMetadata(w http.ResponseWriter, _ *http.Request) {
	u := s.cfg.URL
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, map[string]any{
		"issuer": u, "authorization_endpoint": u + "/oauth/authorize", "token_endpoint": u + "/oauth/token",
		"registration_endpoint": u + "/oauth/register", "scopes_supported": []string{oauthScope},
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
	})
}

func (s *Server) resourceMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, map[string]any{
		"resource": s.cfg.URL + "/mcp", "authorization_servers": []string{s.cfg.URL},
		"scopes_supported": []string{oauthScope}, "bearer_methods_supported": []string{"header"},
		"resource_name": "Owlid hub",
	})
}

// --- registration (RFC 7591), public clients only ---

func validRedirect(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Fragment != "" || p.Host == "" {
		return false
	}
	host := p.Hostname()
	return p.Scheme == "https" || (p.Scheme == "http" && (host == "localhost" || host == "127.0.0.1"))
}

func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request) {
	if !s.limit.allow("dcr:"+clientIP(r), 10) {
		fail(w, http.StatusTooManyRequests, "too many registrations; wait a minute")
		return
	}
	var in OAuthClient
	if decode(r, &in) != nil || len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris is required")
		return
	}
	for _, u := range in.RedirectURIs {
		if !validRedirect(u) {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect URIs must be https (or http on localhost)")
			return
		}
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 80 {
		name = "MCP client"
	}
	id := "oc_" + newID()
	uris, _ := json.Marshal(in.RedirectURIs)
	if _, err := s.store.db.ExecContext(r.Context(), `INSERT INTO oauth_clients (id,name,redirect_uris,created) VALUES (?,?,?,?)`,
		id, name, string(uris), time.Now().Unix()); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"client_id": id, "client_name": name, "redirect_uris": in.RedirectURIs,
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}})
}

// --- consent (the /oauth/authorize page calls these with the passkey session) ---

type authzParams struct {
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	Challenge   string `json:"code_challenge"`
	Method      string `json:"code_challenge_method"`
	State       string `json:"state"`
	Type        string `json:"response_type"`
}

func (s *Server) checkAuthz(ctx context.Context, p authzParams) (*OAuthClient, error) {
	c, err := s.store.oauthClient(ctx, p.ClientID)
	if err != nil {
		return nil, errors.New("unknown client; connect it again from the app")
	}
	switch {
	case !slices.Contains(c.RedirectURIs, p.RedirectURI):
		return nil, errors.New("the redirect address does not match the client's registration")
	case p.Type != "code":
		return nil, errors.New("only response_type=code is supported")
	case p.Method != "S256" || len(p.Challenge) < 43:
		return nil, errors.New("PKCE with S256 is required")
	}
	return c, nil
}

// oauthClientInfo lets the consent page show who is asking.
func (s *Server) oauthClientInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	q := r.URL.Query()
	c, err := s.checkAuthz(r.Context(), authzParams{ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"),
		Challenge: q.Get("code_challenge"), Method: q.Get("code_challenge_method"), Type: q.Get("response_type")})
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	// Show where the code will actually go (this request's redirect_uri),
	// not the first address the client registered: any app can register
	// itself under any name, so the address is what the person can check.
	writeJSON(w, map[string]string{"name": c.Name, "redirect_host": hostOf(q.Get("redirect_uri"))})
}

func hostOf(u string) string {
	p, _ := url.Parse(u)
	return p.Hostname()
}

// oauthConsent issues a code after the signed-in person allows the client.
func (s *Server) oauthConsent(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	var p authzParams
	if decode(r, &p) != nil {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	if _, err := s.checkAuthz(r.Context(), p); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	code, hash := Secret()
	if _, err := s.store.db.ExecContext(r.Context(), `INSERT INTO oauth_codes (code_hash,client_id,user_id,redirect_uri,challenge,expires) VALUES (?,?,?,?,?,?)`,
		hash, p.ClientID, u.ID, p.RedirectURI, p.Challenge, time.Now().Add(codeTTL).Unix()); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	dst, _ := url.Parse(p.RedirectURI)
	q := dst.Query()
	q.Set("code", code)
	if p.State != "" {
		q.Set("state", p.State)
	}
	q.Set("iss", s.cfg.URL)
	dst.RawQuery = q.Encode()
	s.log.Info("oauth consent", "user", u.Name, "client", p.ClientID)
	writeJSON(w, map[string]string{"redirect": dst.String()})
}

// --- token endpoint ---

func oauthError(w http.ResponseWriter, code int, kind, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": kind, "error_description": desc})
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "form body expected")
		return
	}
	ctx := r.Context()
	clientID := r.PostForm.Get("client_id")
	var userID string
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		var redirect, challenge string
		var exp int64
		tx, err := s.store.db.BeginTx(ctx, nil)
		if err != nil {
			oauthError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		defer func() { _ = tx.Rollback() }()
		hash := HashSecret(r.PostForm.Get("code"))
		err = tx.QueryRowContext(ctx, `SELECT user_id,redirect_uri,challenge,expires FROM oauth_codes WHERE code_hash=? AND client_id=?`,
			hash, clientID).Scan(&userID, &redirect, &challenge, &exp)
		_, _ = tx.ExecContext(ctx, `DELETE FROM oauth_codes WHERE code_hash=?`, hash) // single use, even when it fails
		_ = tx.Commit()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		switch {
		case err != nil || time.Now().Unix() > exp:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the code is invalid or expired")
			return
		case redirect != r.PostForm.Get("redirect_uri"):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
			return
		case base64.RawURLEncoding.EncodeToString(sum[:]) != challenge:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
	case "refresh_token":
		uid, cid, err := s.store.useRefresh(ctx, r.PostForm.Get("refresh_token"))
		if errors.Is(err, errRefreshReused) {
			s.refreshReused(ctx, uid, cid)
		}
		if err != nil || (clientID != "" && cid != clientID) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is invalid or expired")
			return
		}
		userID, clientID = uid, cid
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
		return
	}
	access, refresh, err := s.store.issueTokens(ctx, clientID, userID)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": int(accessTTL.Seconds()),
		"refresh_token": refresh, "scope": oauthScope})
}

// Refresh tokens rotate: each one works once. A used one is kept, marked,
// until it expires, so presenting it again is noticed: that means it was
// copied (a stolen token used after the real client, or the reverse), and
// every token of that person and client is revoked.

var errRefreshReused = errors.New("refresh token reused")

// useRefresh spends a refresh token atomically and returns its owner.
func (s *Store) useRefresh(ctx context.Context, token string) (userID, clientID string, err error) {
	h, now := HashSecret(token), s.now().Unix()
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_tokens SET kind='refresh-used' WHERE token_hash=? AND kind='refresh' AND expires>?`, h, now)
	if err != nil {
		return "", "", err
	}
	n, _ := res.RowsAffected()
	var kind string
	if s.db.QueryRowContext(ctx, `SELECT user_id, client_id, kind FROM oauth_tokens WHERE token_hash=? AND expires>?`, h, now).Scan(&userID, &clientID, &kind) != nil {
		return "", "", ErrNotFound
	}
	if n == 0 && kind == "refresh-used" {
		return userID, clientID, errRefreshReused
	}
	if n == 0 {
		return "", "", ErrNotFound
	}
	return userID, clientID, nil
}

// refreshReused revokes the person's tokens for that client and tells the
// security group.
func (s *Server) refreshReused(ctx context.Context, userID, clientID string) {
	_, _ = s.store.db.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE user_id=? AND client_id=?`, userID, clientID)
	name := userID
	if u, err := s.store.User(ctx, userID); err == nil {
		name = u.Name
	}
	data, _ := json.Marshal(map[string]any{"client_id": clientID, "user": name})
	f := StoredFinding{Kind: "oauth_token_reuse", Severity: "high", OwnerID: userID, Data: data, Status: "open", Created: s.store.now(),
		Summary: fmt.Sprintf("A used refresh token of %s's AI assistant connection was presented again: it was probably copied. Every token of that connection was revoked; %s must connect the assistant again.", name, name)}
	if f, ok := s.raiseOnce(ctx, "oauth-reuse:"+userID+":"+clientID, f); ok {
		go s.announceFindings(context.WithoutCancel(ctx), []StoredFinding{f})
	}
	s.log.Warn("oauth refresh token reused: connection revoked", "user", name, "client", clientID)
}
