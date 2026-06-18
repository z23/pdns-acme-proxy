// Package config loads, validates, and normalizes the proxy's YAML config.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	MinKeyLength    = 24
	EnvMasterKey    = "PDNS_MASTER_KEY"
	defaultListen   = "127.0.0.1:8081"
	defaultUpstream = "http://127.0.0.1:8082"
	defaultLogLevel = "info"
)

type Config struct {
	Listen   string   `yaml:"listen"`
	Upstream Upstream `yaml:"upstream"`
	LogLevel string   `yaml:"log_level"`
	Apps     []App    `yaml:"apps"`
}

type Upstream struct {
	URL       string `yaml:"url"`
	MasterKey string `yaml:"master_key"`
}

type App struct {
	Name           string          `yaml:"name"`
	Key            string          `yaml:"key"`
	AllowedRecords []AllowedRecord `yaml:"allowed_records"`
}

type AllowedRecord struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`
}

// FileModeWarning is returned by Load (alongside the parsed Config) when the
// config file's permissions are looser than 0600. The caller should log this
// at warn level but proceed.
type FileModeWarning struct {
	Path string
	Mode os.FileMode
}

func (e *FileModeWarning) Error() string {
	return fmt.Sprintf("config file %s mode is %o, recommend 0600 or stricter", e.Path, e.Mode.Perm())
}

// Load reads and validates the config file at path. It applies the
// PDNS_MASTER_KEY environment override, normalizes all FQDNs, and runs
// Validate. The returned warn value, if non-nil, is a non-fatal warning
// (currently only FileModeWarning); the returned err is fatal.
func Load(path string) (cfg *Config, warn error, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat config: %w", err)
	}
	if info.Mode().Perm()&^0o600 != 0 {
		warn = &FileModeWarning{Path: path, Mode: info.Mode()}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, warn, fmt.Errorf("read config: %w", err)
	}

	c := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, warn, fmt.Errorf("parse config: %w", err)
	}

	applyDefaults(c)

	if envKey, set := os.LookupEnv(EnvMasterKey); set {
		c.Upstream.MasterKey = envKey
	}

	NormalizeFQDNs(c)

	if err := c.Validate(); err != nil {
		return nil, warn, err
	}
	return c, warn, nil
}

func applyDefaults(c *Config) {
	if c.Listen == "" {
		c.Listen = defaultListen
	}
	if c.Upstream.URL == "" {
		c.Upstream.URL = defaultUpstream
	}
	if c.LogLevel == "" {
		c.LogLevel = defaultLogLevel
	}
}

// NormalizeFQDNs canonicalizes every AllowedRecord name in cfg: lowercase with
// a single trailing dot. Types are uppercased. Idempotent.
func NormalizeFQDNs(c *Config) {
	for i := range c.Apps {
		for j := range c.Apps[i].AllowedRecords {
			r := &c.Apps[i].AllowedRecords[j]
			r.Name = NormalizeName(r.Name)
			r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
		}
	}
}

// NormalizeName lowercases a DNS name and ensures it has a single trailing
// dot. An empty input returns an empty string.
func NormalizeName(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// Validate runs every refuse-to-start check listed in the spec.
// It is pure (no I/O) so tests can build Config literals and check them.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is nil")
	}

	if _, err := url.Parse(c.Upstream.URL); err != nil || c.Upstream.URL == "" {
		return fmt.Errorf("upstream.url is not a valid URL: %q", c.Upstream.URL)
	}
	u, _ := url.Parse(c.Upstream.URL)
	if u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("upstream.url must be absolute: %q", c.Upstream.URL)
	}

	if c.Upstream.MasterKey == "" {
		return fmt.Errorf("upstream.master_key is empty (set in config or %s)", EnvMasterKey)
	}
	// The master key is the most powerful credential in the system; hold it to
	// at least the same length floor as the per-app keys. TrimSpace so an
	// all-whitespace value cannot pass the empty check above.
	if len(strings.TrimSpace(c.Upstream.MasterKey)) < MinKeyLength {
		return fmt.Errorf("upstream.master_key must be at least %d characters", MinKeyLength)
	}

	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log_level must be debug|info|warn|error, got %q", c.LogLevel)
	}

	if len(c.Apps) == 0 {
		return errors.New("at least one app is required")
	}

	seenName := map[string]struct{}{}
	seenKey := map[string]struct{}{}
	for i, a := range c.Apps {
		if a.Name == "" {
			return fmt.Errorf("apps[%d]: name is required", i)
		}
		if _, dup := seenName[a.Name]; dup {
			return fmt.Errorf("apps[%d]: duplicate name %q", i, a.Name)
		}
		seenName[a.Name] = struct{}{}

		// Reject surrounding whitespace outright rather than trimming for some
		// checks but not others. LookupApp compares the stored key verbatim, so
		// a padded key would (a) be a secret clients could never present, and
		// (b) evade the duplicate check against a logically identical un-padded
		// key. Requiring the stored form to equal its trimmed form keeps
		// validation, storage, and lookup on the same value.
		if strings.TrimSpace(a.Key) != a.Key {
			return fmt.Errorf("apps[%d] %q: key must not have leading or trailing whitespace", i, a.Name)
		}
		if len(a.Key) < MinKeyLength {
			return fmt.Errorf("apps[%d] %q: key must be at least %d characters", i, a.Name, MinKeyLength)
		}
		if _, dup := seenKey[a.Key]; dup {
			return fmt.Errorf("apps[%d] %q: duplicate key (shared with another app)", i, a.Name)
		}
		seenKey[a.Key] = struct{}{}

		if len(a.AllowedRecords) == 0 {
			return fmt.Errorf("apps[%d] %q: allowed_records must not be empty", i, a.Name)
		}
		for j, r := range a.AllowedRecords {
			if r.Name == "" {
				return fmt.Errorf("apps[%d] %q: allowed_records[%d]: name is required", i, a.Name, j)
			}
			if r.Type == "" {
				return fmt.Errorf("apps[%d] %q: allowed_records[%d]: type is required", i, a.Name, j)
			}
		}
	}

	return nil
}

// IsLoopback reports whether the bind address is a loopback address.
// Used by main() to emit a startup warning.
func (c *Config) IsLoopback() bool {
	host := c.Listen
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return strings.HasPrefix(host, "127.")
}
