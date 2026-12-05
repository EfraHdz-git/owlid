// Package gateway is Owlid's MCP gateway: one MCP server that each agent
// launches as `owlid mcp`, fronting the MCP servers the user (and later the
// hub catalog) configures. Every tool call passes through the daemon's
// policy, approvals and audit before it reaches the real server. See
// docs/ARCHITECTURE.md section 12.2.
package gateway

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Server is one upstream MCP server: a local command (stdio) or a URL
// (streamable HTTP). ${VAR} in args, env, url and headers is read from the
// environment, so secrets stay out of the file.
type Server struct {
	Command string            `yaml:"command,omitempty"`
	Args    []string          `yaml:"args,omitempty"`
	Env     map[string]string `yaml:"env,omitempty"`
	Dir     string            `yaml:"dir,omitempty"`
	URL     string            `yaml:"url,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`
	// Disabled keeps an entry in the file without starting it.
	Disabled bool `yaml:"disabled,omitempty"`
	// Literal: use the fields as given, without ${VAR} expansion. Company
	// servers come from the hub, and the hub must not be able to read the
	// developer's environment through them.
	Literal bool `yaml:"-"`
}

// Config is ~/.owlid/mcp.yaml.
type Config struct {
	Servers map[string]Server `yaml:"servers"`
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// LoadConfig reads path; a missing file is an empty configuration.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &Config{Servers: map[string]Server{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Servers == nil {
		c.Servers = map[string]Server{}
	}
	for name, s := range c.Servers {
		if err := s.validate(name); err != nil {
			return nil, fmt.Errorf("%s: server %q: %w", path, name, err)
		}
	}
	return &c, nil
}

// Validate checks a server definition and its name.
func (s Server) Validate(name string) error { return s.validate(name) }

func (s Server) validate(name string) error {
	switch {
	case !validName.MatchString(name):
		return errors.New("names are 1 to 31 lowercase letters, digits or dashes")
	case (s.Command == "") == (s.URL == ""):
		return errors.New("set exactly one of command or url")
	case s.URL != "":
		u, err := url.Parse(s.URL)
		if err != nil || u.Host == "" {
			return errors.New("the URL is not valid")
		}
		local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
		if u.Scheme != "https" && (u.Scheme != "http" || !local) {
			return errors.New("the URL must be https (http only for localhost)")
		}
	}
	return nil
}

// Names lists the enabled servers, sorted.
func (c *Config) Names() []string {
	var out []string
	for n, s := range c.Servers {
		if !s.Disabled {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expand replaces ${VAR} with the environment value; missing ones are
// reported so a server does not start with an empty token.
func expand(s string, missing *[]string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string {
		name := m[2 : len(m)-1]
		v, ok := os.LookupEnv(name)
		if !ok {
			*missing = append(*missing, name)
		}
		return v
	})
}

func expandAll(in []string, missing *[]string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = expand(s, missing)
	}
	return out
}

func expandMap(in map[string]string, missing *[]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = expand(v, missing)
	}
	return out
}

func missingErr(missing []string) error {
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("environment variables not set: %s", strings.Join(missing, ", "))
}
