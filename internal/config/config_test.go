package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validConfig() *Config {
	return &Config{
		Listen: "127.0.0.1:8081",
		Upstream: Upstream{
			URL:       "http://127.0.0.1:8082",
			MasterKey: "the-real-pdns-master-key-xyz",
		},
		LogLevel: "info",
		Apps: []App{
			{
				Name: "app1",
				Key:  "app1-secret-key-at-least-32-chars",
				AllowedRecords: []AllowedRecord{
					{Name: "_acme-challenge.app1.example.com.", Type: "TXT"},
				},
			},
		},
	}
}

func TestValidate_OK(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("valid config should pass: %v", err)
	}
}

func TestValidate_Failures(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"empty upstream url", func(c *Config) { c.Upstream.URL = "" }, "upstream.url"},
		{"non-absolute upstream url", func(c *Config) { c.Upstream.URL = "/no-scheme" }, "absolute"},
		{"empty master key", func(c *Config) { c.Upstream.MasterKey = "" }, "master_key"},
		{"short master key", func(c *Config) { c.Upstream.MasterKey = "short" }, "master_key must be at least"},
		{"whitespace master key", func(c *Config) { c.Upstream.MasterKey = strings.Repeat(" ", 40) }, "master_key must be at least"},
		{"bad log level", func(c *Config) { c.LogLevel = "trace" }, "log_level"},
		{"no apps", func(c *Config) { c.Apps = nil }, "at least one app"},
		{"empty app name", func(c *Config) { c.Apps[0].Name = "" }, "name is required"},
		{"short key", func(c *Config) { c.Apps[0].Key = "tooshort" }, "at least"},
		{"whitespace-padded key", func(c *Config) { c.Apps[0].Key = "  " + c.Apps[0].Key + "  " }, "whitespace"},
		{"duplicate name", func(c *Config) {
			c.Apps = append(c.Apps, App{
				Name: "app1", Key: "another-key-at-least-32-characters-long",
				AllowedRecords: []AllowedRecord{{Name: "a.example.com.", Type: "TXT"}},
			})
		}, "duplicate name"},
		{"duplicate key", func(c *Config) {
			c.Apps = append(c.Apps, App{
				Name: "app2", Key: c.Apps[0].Key,
				AllowedRecords: []AllowedRecord{{Name: "a.example.com.", Type: "TXT"}},
			})
		}, "duplicate key"},
		{"empty allowed_records", func(c *Config) { c.Apps[0].AllowedRecords = nil }, "allowed_records"},
		{"missing record name", func(c *Config) { c.Apps[0].AllowedRecords[0].Name = "" }, "name is required"},
		{"missing record type", func(c *Config) { c.Apps[0].AllowedRecords[0].Type = "" }, "type is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestNormalizeName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Example.COM", "example.com."},
		{"example.com.", "example.com."},
		{"  Example.com  ", "example.com."},
		{"", ""},
		{"_ACME-Challenge.app.Example.com", "_acme-challenge.app.example.com."},
	}
	for _, c := range cases {
		if got := NormalizeName(c.in); got != c.want {
			t.Errorf("NormalizeName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeFQDNs(t *testing.T) {
	c := &Config{Apps: []App{{
		AllowedRecords: []AllowedRecord{
			{Name: "Example.COM", Type: "txt"},
			{Name: "other.example.com.", Type: "  a  "},
		},
	}}}
	NormalizeFQDNs(c)
	got := c.Apps[0].AllowedRecords
	if got[0].Name != "example.com." || got[0].Type != "TXT" {
		t.Errorf("row 0 = %+v", got[0])
	}
	if got[1].Name != "other.example.com." || got[1].Type != "A" {
		t.Errorf("row 1 = %+v", got[1])
	}
}

func TestLoad_EnvOverridesMasterKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
listen: "127.0.0.1:8081"
upstream:
  url: "http://127.0.0.1:8082"
  master_key: "from-config-aaaaaaaaaaaaaaaaaaaa"
log_level: "info"
apps:
  - name: "app1"
    key: "app1-secret-key-at-least-32-chars"
    allowed_records:
      - name: "_acme-challenge.app1.example.com."
        type: "TXT"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(EnvMasterKey, "from-env-xxxxxxxxxxxxxxxxxxxxxxxx")
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Upstream.MasterKey != "from-env-xxxxxxxxxxxxxxxxxxxxxxxx" {
		t.Errorf("env should override config: got %q", cfg.Upstream.MasterKey)
	}
}

func TestLoad_EmptyEnvFailsValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
upstream:
  url: "http://127.0.0.1:8082"
  master_key: "from-config-aaaaaaaaaaaaaaaaaaaa"
apps:
  - name: "app1"
    key: "app1-secret-key-at-least-32-chars"
    allowed_records:
      - name: "a.example.com."
        type: "TXT"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvMasterKey, "")
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "master_key") {
		t.Fatalf("expected master_key error, got %v", err)
	}
}

func TestLoad_LooseFileModeWarns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
upstream:
  url: "http://127.0.0.1:8082"
  master_key: "from-config-aaaaaaaaaaaaaaaaaaaa"
apps:
  - name: "app1"
    key: "app1-secret-key-at-least-32-chars"
    allowed_records:
      - name: "a.example.com."
        type: "TXT"
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, warn, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg == nil {
		t.Fatal("cfg nil")
	}
	if warn == nil {
		t.Fatal("expected file-mode warning")
	}
	if _, ok := warn.(*FileModeWarning); !ok {
		t.Errorf("want FileModeWarning, got %T", warn)
	}
}

func TestLoad_NormalizesFQDNs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
upstream:
  url: "http://127.0.0.1:8082"
  master_key: "from-config-aaaaaaaaaaaaaaaaaaaa"
apps:
  - name: "app1"
    key: "app1-secret-key-at-least-32-chars"
    allowed_records:
      - name: "_ACME-Challenge.App1.Example.COM"
        type: "txt"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	r := cfg.Apps[0].AllowedRecords[0]
	if r.Name != "_acme-challenge.app1.example.com." {
		t.Errorf("name not normalized: %q", r.Name)
	}
	if r.Type != "TXT" {
		t.Errorf("type not uppercased: %q", r.Type)
	}
}

func TestIsLoopback(t *testing.T) {
	cases := []struct {
		listen string
		want   bool
	}{
		{"127.0.0.1:8081", true},
		{"localhost:8081", true},
		{"[::1]:8081", true},
		{"0.0.0.0:8081", false},
		{"192.168.1.1:8081", false},
	}
	for _, c := range cases {
		cfg := &Config{Listen: c.listen}
		if got := cfg.IsLoopback(); got != c.want {
			t.Errorf("IsLoopback(%q) = %v, want %v", c.listen, got, c.want)
		}
	}
}
