// Package config holds Owlid's per-user settings (config.yaml) and runtime
// state (state.json) in the state directory.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultHold is how long an escalation waits for a remote human before it
// is parked.
const DefaultHold = 5 * time.Minute

// Config is config.yaml.
type Config struct {
	// HoldTimeout is a Go duration ("5m"). Empty means DefaultHold.
	// Profile names a built-in profile layered as a locked policy (admin,
	// staff, senior, junior). Empty means no profile.
	Profile     string `yaml:"profile,omitempty"`
	HoldTimeout string `yaml:"hold_timeout,omitempty"`
	// AwayAfter is the idle time (Go duration) after which auto mode treats
	// the developer as away. Empty means DefaultAwayAfter.
	AwayAfter string `yaml:"away_after,omitempty"`
	// PromptIdle (Go duration): in auto mode an escalation uses the agent's
	// own prompt only if the keyboard or mouse was used within this long;
	// otherwise it goes to the phone first and moves back to the terminal
	// when the user returns. Empty means DefaultPromptIdle; set it equal to
	// away_after for the old behavior.
	PromptIdle string `yaml:"prompt_idle,omitempty"`
	// UIPort is the loopback port of the local web UI (default 7781; -1 disables it).
	UIPort   int       `yaml:"ui_port,omitempty"`
	Ntfy     *Ntfy     `yaml:"ntfy,omitempty"`
	WhatsApp *WhatsApp `yaml:"whatsapp,omitempty"`
	Backup   *Backup   `yaml:"backup,omitempty"`
	// AgentAPI turns on the API for autonomous agents (owlid agents).
	AgentAPI *AgentAPI `yaml:"agent_api,omitempty"`
}

// Backup configures the copies of agent conversations, memory and rules.
type Backup struct {
	Enabled  *bool  `yaml:"enabled,omitempty"`   // default true
	Dir      string `yaml:"dir,omitempty"`       // default <state dir>/backups
	KeepDays int    `yaml:"keep_days,omitempty"` // default 90; the newest copy of a file is always kept
}

// DefaultBackupKeepDays is how long older copies are kept.
const DefaultBackupKeepDays = 90

// BackupOn tells whether the daemon backs up agent context.
func (c *Config) BackupOn() bool {
	return c.Backup == nil || c.Backup.Enabled == nil || *c.Backup.Enabled
}

// BackupDir is the backup folder (stateDir is Owlid's state directory).
func (c *Config) BackupDir(stateDir string) string {
	if c.Backup != nil && c.Backup.Dir != "" {
		return c.Backup.Dir
	}
	return filepath.Join(stateDir, "backups")
}

// BackupKeepDays is how many days of older copies are kept.
func (c *Config) BackupKeepDays() int {
	if c.Backup != nil && c.Backup.KeepDays > 0 {
		return c.Backup.KeepDays
	}
	return DefaultBackupKeepDays
}

// WhatsApp configures notifications through the WhatsApp Business Cloud API.
type WhatsApp struct {
	PhoneNumberID string   `yaml:"phone_number_id"`
	Token         string   `yaml:"token"`
	To            []string `yaml:"to"`       // recipients, digits with country code (e.g. 5215512345678)
	Template      string   `yaml:"template"` // an approved template (business-initiated messages require one)
	Language      string   `yaml:"language,omitempty"`
	// Params fills the template's body variables in order. Placeholders:
	// {title} ("Owlid approval needed") and {summary} (one-line, redacted).
	Params     []string `yaml:"params,omitempty"`
	APIVersion string   `yaml:"api_version,omitempty"`
	BaseURL    string   `yaml:"base_url,omitempty"` // default https://graph.facebook.com
}

// Notifiers names the configured channels.
func (c *Config) Notifiers() []string {
	var out []string
	if c.Ntfy != nil {
		out = append(out, "ntfy")
	}
	if c.WhatsApp != nil {
		out = append(out, "whatsapp")
	}
	return out
}

// Ntfy configures phone notifications through an ntfy server.
type Ntfy struct {
	Server     string `yaml:"server"`      // e.g. https://ntfy.sh
	Topic      string `yaml:"topic"`       // the phone subscribes here
	ReplyTopic string `yaml:"reply_topic"` // action buttons publish decisions here
	Secret     string `yaml:"secret"`      // HMAC key that signs action payloads
	Token      string `yaml:"token,omitempty"`
}

// AgentAPI is where the daemon serves autonomous agents. An address other
// than loopback needs TLS (or put a TLS reverse proxy in front of
// 127.0.0.1).
type AgentAPI struct {
	Addr    string `yaml:"addr"` // host:port, e.g. 127.0.0.1:7341
	TLSCert string `yaml:"tls_cert,omitempty"`
	TLSKey  string `yaml:"tls_key,omitempty"`
}

// DefaultAwayAfter is the idle time after which auto mode means away.
const DefaultAwayAfter = 5 * time.Minute

// Away returns the parsed away-after threshold.
func (c *Config) Away() time.Duration {
	if d, err := time.ParseDuration(c.AwayAfter); err == nil && d > 0 {
		return d
	}
	return DefaultAwayAfter
}

// DefaultPromptIdle is how recently the user must have been active for an
// escalation to use the agent's own prompt in auto mode.
const DefaultPromptIdle = time.Minute

// Prompt returns the parsed prompt_idle threshold.
func (c *Config) Prompt() time.Duration {
	if d, err := time.ParseDuration(c.PromptIdle); err == nil && d > 0 {
		return d
	}
	return DefaultPromptIdle
}

// Hold returns the parsed hold timeout.
func (c *Config) Hold() time.Duration {
	if d, err := time.ParseDuration(c.HoldTimeout); err == nil && d > 0 {
		return d
	}
	return DefaultHold
}

func configPath(dir string) string { return filepath.Join(dir, "config.yaml") }

// Load reads config.yaml; a missing file yields an empty Config.
func Load(dir string) (*Config, error) {
	data, err := os.ReadFile(configPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath(dir), err)
	}
	if c.AwayAfter != "" {
		if _, err := time.ParseDuration(c.AwayAfter); err != nil {
			return nil, fmt.Errorf("%s: away_after: %w", configPath(dir), err)
		}
	}
	if c.AgentAPI != nil && c.AgentAPI.Addr == "" {
		return nil, fmt.Errorf("%s: agent_api: addr is required (for example 127.0.0.1:7341)", configPath(dir))
	}
	if c.PromptIdle != "" {
		if _, err := time.ParseDuration(c.PromptIdle); err != nil {
			return nil, fmt.Errorf("%s: prompt_idle: %w", configPath(dir), err)
		}
	}
	if c.HoldTimeout != "" {
		if _, err := time.ParseDuration(c.HoldTimeout); err != nil {
			return nil, fmt.Errorf("%s: hold_timeout: %w", configPath(dir), err)
		}
	}
	if n := c.Ntfy; n != nil && (n.Server == "" || n.Topic == "" || n.ReplyTopic == "" || len(n.Secret) < 32) {
		return nil, fmt.Errorf("%s: ntfy needs server, topic, reply_topic and a secret of at least 32 hex characters", configPath(dir))
	}
	if w := c.WhatsApp; w != nil && (w.PhoneNumberID == "" || w.Token == "" || len(w.To) == 0 || w.Template == "") {
		return nil, fmt.Errorf("%s: whatsapp needs phone_number_id, token, to and template", configPath(dir))
	}
	return &c, nil
}

// Save writes config.yaml with owner-only permissions.
func Save(dir string, c *Config) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return writePrivate(configPath(dir), data)
}

// NewNtfy returns ntfy settings with unguessable topics and a fresh secret.
func NewNtfy(server, token string) *Ntfy {
	topic := "owlid-" + randomHex(12)
	return &Ntfy{Server: server, Topic: topic, ReplyTopic: topic + "-reply", Secret: randomHex(32), Token: token}
}

// Mode is whether escalations go to the agent's native prompt (desk) or to
// a remote human (away). Auto decides from presence (idle time); desk and
// away are manual overrides.
type Mode string

const (
	ModeAuto Mode = "auto"
	ModeDesk Mode = "desk"
	ModeAway Mode = "away"
)

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool { return m == ModeAuto || m == ModeDesk || m == ModeAway }

// State is state.json: runtime state the daemon persists across restarts.
type State struct {
	Mode Mode `json:"mode"`
}

func statePath(dir string) string { return filepath.Join(dir, "state.json") }

// LoadState reads state.json; missing or unreadable state means auto mode.
func LoadState(dir string) State {
	var s State
	if data, err := os.ReadFile(statePath(dir)); err == nil {
		_ = json.Unmarshal(data, &s)
	}
	if !s.Mode.Valid() {
		s.Mode = ModeAuto
	}
	return s
}

// SaveState writes state.json.
func SaveState(dir string, s State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writePrivate(statePath(dir), data)
}

func writePrivate(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
