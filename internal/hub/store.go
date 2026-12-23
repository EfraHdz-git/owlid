// Package hub is Owlid's optional server: people and their passkeys,
// enrolled devices, and escalations routed from a device's daemon to the
// people allowed to approve them. The hub never connects to developer
// machines: daemons call out to it and long-poll for decisions.
package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite" // pure-Go driver, no cgo
)

// Roles in increasing authority. An approver group named after a role
// ("@senior") is satisfied by that role or any higher one, like a
// supervisor override at a register.
var Roles = []string{"junior", "senior", "staff", "admin"}

// ErrNotFound means the row does not exist (or expired).
var ErrNotFound = errors.New("not found")

// User is a person who can enroll devices and approve requests.
type User struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"` // login name, unique
	Display string   `json:"display"`
	Role    string   `json:"role"`
	Groups  []string `json:"groups,omitempty"` // extra groups, e.g. "security"
	Phone   string   `json:"phone,omitempty"`  // WhatsApp, digits with country code
	Handle  []byte   `json:"-"`                // WebAuthn user handle (random)
	Created time.Time

	creds []webauthn.Credential
}

// WebAuthn user interface.
func (u *User) WebAuthnID() []byte                         { return u.Handle }
func (u *User) WebAuthnName() string                       { return u.Name }
func (u *User) WebAuthnDisplayName() string                { return u.Display }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// PersonGroup is the approver group of exactly one person: "@person:maria"
// (an autonomous agent's owner, see the daemon's "@owner").
const PersonGroup = "person:"

// CanApprove reports whether u belongs to any of the approver groups.
// No groups means the request is the device owner's own (solo mode).
func (u *User) CanApprove(groups []string) bool {
	rank := slices.Index(Roles, u.Role)
	for _, g := range groups {
		g = strings.TrimPrefix(g, "@")
		if name, ok := strings.CutPrefix(g, PersonGroup); ok {
			if name != "" && strings.EqualFold(name, u.Name) {
				return true
			}
			continue // never a role or group name
		}
		if r := slices.Index(Roles, g); r >= 0 && rank >= r {
			return true
		}
		if slices.Contains(u.Groups, g) {
			return true
		}
	}
	return false
}

// Store is the hub database.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, display TEXT NOT NULL,
  role TEXT NOT NULL, groups TEXT NOT NULL DEFAULT '[]', phone TEXT NOT NULL DEFAULT '', handle BLOB NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, data TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS invites (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
  created INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS device_codes (user_code TEXT PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  user_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, owner_id TEXT NOT NULL, data TEXT NOT NULL,
  approvers TEXT NOT NULL, tier TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', decided_by TEXT NOT NULL DEFAULT '',
  via TEXT NOT NULL DEFAULT 'passkey', decided_at INTEGER NOT NULL DEFAULT 0, evidence TEXT NOT NULL DEFAULT '', signature TEXT NOT NULL DEFAULT '',
  delivered INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS requests_device ON requests(device_id, status, delivered);
`

// OpenStore opens (creating if needed) the hub database in dir.
func OpenStore(dir string) (*Store, error) {
	path := filepath.Join(dir, "hub.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: one writer; keeps busy errors away
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("hub schema: %w", err)
	}
	// Migrations for databases created by earlier versions (errors mean the
	// column already exists).
	_, _ = db.Exec(`ALTER TABLE requests ADD COLUMN via TEXT NOT NULL DEFAULT 'passkey'`)
	for _, m := range append(append(append(claudeMigrations, reminderMigrations...), requesterMigrations...), append(append(append(leadMigrations, answerMigrations...), fallbackMigrations...), quorumMigrations...)...) {
		_, _ = db.Exec(m)
	}
	_, _ = db.Exec(`ALTER TABLE devices ADD COLUMN audit_key TEXT NOT NULL DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE devices ADD COLUMN audit_reported INTEGER NOT NULL DEFAULT 0`)
	if _, err := db.Exec(rosterSchema + auditSchema + oauthSchemaSQL + mcpCodesSchema + eventsSchema + settingsSchema + catalogSchema + bundlesSchema + securitySchema + availabilitySchema + quorumSchema + usageSchema + profilesSchema + canarySchema + postureSchema + huntSchema + containmentSchema + leaseSchema + deviceMCPSchema + spotSchema + relaySeenSchema + tokensSchema + agentsSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("hub schema: %w", err)
	}
	for _, m := range append(huntMigrations, agentsMigrations...) { // tables above must exist first
		_, _ = db.Exec(m)
	}
	return &Store{db: db, now: time.Now}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Secret returns a random URL-safe token and its storage hash.
func Secret() (token, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, HashSecret(token)
}

// HashSecret is how bearer secrets are stored: never in plain text.
func HashSecret(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AddUser creates a person and returns a one-time invite token for
// registering their first passkey.
func (s *Store) AddUser(ctx context.Context, name, display, role, phone string, groups []string, inviteTTL time.Duration) (*User, string, error) {
	if !slices.Contains(Roles, role) {
		return nil, "", fmt.Errorf("role must be one of %s", strings.Join(Roles, ", "))
	}
	if display == "" {
		display = name
	}
	handle := make([]byte, 32)
	_, _ = rand.Read(handle)
	u := &User{ID: newID(), Name: strings.ToLower(name), Display: display, Role: role, Groups: groups, Phone: phone, Handle: handle, Created: s.now()}
	g, _ := json.Marshal(groups)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO users (id,name,display,role,groups,phone,handle,created) VALUES (?,?,?,?,?,?,?,?)`,
		u.ID, u.Name, u.Display, u.Role, string(g), u.Phone, u.Handle, u.Created.Unix()); err != nil {
		return nil, "", err
	}
	tok, err := s.Invite(ctx, u.ID, inviteTTL)
	return u, tok, err
}

// Invite issues a new one-time passkey registration link token for a user.
func (s *Store) Invite(ctx context.Context, userID string, ttl time.Duration) (string, error) {
	tok, hash := Secret()
	_, err := s.db.ExecContext(ctx, `INSERT INTO invites (token_hash,user_id,expires) VALUES (?,?,?)`, hash, userID, s.now().Add(ttl).Unix())
	return tok, err
}

// InviteUser resolves an invite token without consuming it.
func (s *Store) InviteUser(ctx context.Context, token string) (*User, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT user_id FROM invites WHERE token_hash=? AND expires>?`, HashSecret(token), s.now().Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

// ConsumeInvite deletes an invite after a passkey was registered with it.
func (s *Store) ConsumeInvite(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM invites WHERE token_hash=?`, HashSecret(token))
	return err
}

const userCols = `id,name,display,role,groups,phone,handle,created`

func (s *Store) scanUser(ctx context.Context, row *sql.Row) (*User, error) {
	var u User
	var groups string
	var created int64
	if err := row.Scan(&u.ID, &u.Name, &u.Display, &u.Role, &groups, &u.Phone, &u.Handle, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(groups), &u.Groups)
	u.Created = time.Unix(created, 0)
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM credentials WHERE user_id=? ORDER BY created`, u.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var data string
		var c webauthn.Credential
		if rows.Scan(&data) == nil && json.Unmarshal([]byte(data), &c) == nil {
			u.creds = append(u.creds, c)
		}
	}
	return &u, rows.Err()
}

// User loads a person by id, with their credentials.
func (s *Store) User(ctx context.Context, id string) (*User, error) {
	return s.scanUser(ctx, s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
}

// UserByName loads a person by login name.
func (s *Store) UserByName(ctx context.Context, name string) (*User, error) {
	return s.scanUser(ctx, s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name=?`, strings.ToLower(name)))
}

// UserByHandle loads a person by WebAuthn user handle (discoverable login).
func (s *Store) UserByHandle(ctx context.Context, handle []byte) (*User, error) {
	return s.scanUser(ctx, s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE handle=?`, handle))
}

// Users lists everyone, by name.
func (s *Store) Users(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()
	out := make([]*User, 0, len(ids))
	for _, id := range ids {
		if u, err := s.User(ctx, id); err == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

// SaveCredential stores a new or updated (sign count) passkey.
func (s *Store) SaveCredential(ctx context.Context, userID string, c *webauthn.Credential) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	id := base64.RawURLEncoding.EncodeToString(c.ID)
	_, err = s.db.ExecContext(ctx, `INSERT INTO credentials (id,user_id,data,created) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE user_id=excluded.user_id`, id, userID, string(data), s.now().Unix())
	return err
}

// NewSession issues a browser session token for a user.
func (s *Store) NewSession(ctx context.Context, userID string, ttl time.Duration) (string, error) {
	tok, hash := Secret()
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash,user_id,expires) VALUES (?,?,?)`, hash, userID, s.now().Add(ttl).Unix())
	return tok, err
}

// SessionUser resolves a browser session token.
func (s *Store) SessionUser(ctx context.Context, token string) (*User, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT user_id FROM sessions WHERE token_hash=? AND expires>?`, HashSecret(token), s.now().Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

// EndSession deletes a browser session.
func (s *Store) EndSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, HashSecret(token))
	return err
}

// Backup writes a consistent copy of the database to path (VACUUM INTO,
// safe while the hub is running).
func (s *Store) Backup(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// Purge deletes expired invites, sessions, device codes, OAuth tokens and
// codes, WhatsApp approval codes, and relayed message ids older than a day.
func (s *Store) Purge(ctx context.Context) {
	now := s.now().Unix()
	for _, t := range []string{"invites", "sessions", "device_codes", "oauth_tokens", "oauth_codes", "mcp_codes"} { // fixed names
		_, _ = s.db.ExecContext(ctx, `DELETE FROM `+t+` WHERE expires<=?`, now)
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM relay_seen WHERE at<=?`, now-86400)
}
