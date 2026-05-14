package auth

import (
	"testing"

	"github.com/z23/pdns-acme-proxy/internal/config"
)

func appFixture() *config.App {
	return &config.App{
		Name: "app1",
		Key:  "app1-secret-key-at-least-32-chars",
		AllowedRecords: []config.AllowedRecord{
			{Name: "_acme-challenge.app1.example.com.", Type: "TXT"},
			{Name: "_acme-challenge.www.app1.example.com.", Type: "TXT"},
		},
	}
}

func TestLookupApp(t *testing.T) {
	apps := []config.App{
		{Name: "a", Key: "key-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{Name: "b", Key: "key-bbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	if got := LookupApp(apps, "key-bbbbbbbbbbbbbbbbbbbbbbbbbbbb"); got == nil || got.Name != "b" {
		t.Errorf("LookupApp b: %+v", got)
	}
	if got := LookupApp(apps, "missing"); got != nil {
		t.Errorf("LookupApp missing should be nil, got %+v", got)
	}
	if got := LookupApp(apps, ""); got != nil {
		t.Errorf("LookupApp empty should be nil, got %+v", got)
	}
}

func TestDecide(t *testing.T) {
	patch := func(rrsets ...[2]string) []byte {
		body := `{"rrsets":[`
		for i, rs := range rrsets {
			if i > 0 {
				body += ","
			}
			body += `{"name":"` + rs[0] + `","type":"` + rs[1] + `","changetype":"REPLACE","records":[]}`
		}
		body += `]}`
		return []byte(body)
	}

	type tc struct {
		name           string
		app            *config.App
		method, path   string
		body           []byte
		wantAllow      bool
		wantStatus     int
		wantDenyReason string
	}

	cases := []tc{
		{
			name: "unknown key",
			app:  nil, method: "GET", path: "/api/v1/servers/localhost/zones",
			wantStatus: 401, wantDenyReason: ReasonUnknownKey,
		},
		{
			name: "GET zones list always allowed",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones",
			wantAllow: true,
		},
		{
			name: "GET zone in scope",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/example.com.",
			wantAllow: true,
		},
		{
			name: "GET zone in scope (no trailing dot in url)",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/example.com",
			wantAllow: true,
		},
		{
			name: "GET zone exact match (allowed name == zone)",
			app: &config.App{AllowedRecords: []config.AllowedRecord{
				{Name: "example.com.", Type: "TXT"},
			}},
			method: "GET", path: "/api/v1/servers/localhost/zones/example.com.",
			wantAllow: true,
		},
		{
			name: "GET zone not in scope",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/other.com.",
			wantStatus: 403, wantDenyReason: ReasonRecordNotAllowed,
		},
		{
			name: "GET zone URL-encoded",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/example.com%2E",
			wantAllow: true,
		},
		{
			name: "PATCH allowed pair",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body:      patch([2]string{"_acme-challenge.app1.example.com.", "TXT"}),
			wantAllow: true,
		},
		{
			name: "PATCH allowed name + wrong type",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body:       patch([2]string{"_acme-challenge.app1.example.com.", "A"}),
			wantStatus: 403, wantDenyReason: ReasonRecordNotAllowed,
		},
		{
			name: "PATCH wrong name + allowed type",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body:       patch([2]string{"_acme-challenge.app2.example.com.", "TXT"}),
			wantStatus: 403, wantDenyReason: ReasonRecordNotAllowed,
		},
		{
			name: "PATCH case-insensitive name match",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body:      patch([2]string{"_ACME-Challenge.App1.Example.COM", "txt"}),
			wantAllow: true,
		},
		{
			name: "PATCH multi-rrset one bad ⇒ whole request denied",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body: patch(
				[2]string{"_acme-challenge.app1.example.com.", "TXT"},
				[2]string{"_acme-challenge.app2.example.com.", "TXT"},
			),
			wantStatus: 403, wantDenyReason: ReasonRecordNotAllowed,
		},
		{
			name: "PATCH multi-rrset all allowed",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body: patch(
				[2]string{"_acme-challenge.app1.example.com.", "TXT"},
				[2]string{"_acme-challenge.www.app1.example.com.", "TXT"},
			),
			wantAllow: true,
		},
		{
			name: "PATCH malformed JSON",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body:       []byte(`{not json`),
			wantStatus: 400, wantDenyReason: ReasonMalformedBody,
		},
		{
			name: "PATCH empty rrsets",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/example.com.",
			body:       []byte(`{"rrsets":[]}`),
			wantStatus: 400, wantDenyReason: ReasonMalformedBody,
		},
		{
			name: "DELETE on zone ⇒ endpoint not supported",
			app:  appFixture(), method: "DELETE", path: "/api/v1/servers/localhost/zones/example.com.",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "POST /zones (create zone) ⇒ endpoint not supported",
			app:  appFixture(), method: "POST", path: "/api/v1/servers/localhost/zones",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "sub-path under zone (e.g. /export) ⇒ endpoint not supported",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/example.com./export",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "unknown path",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/cryptokeys",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "healthz allowed without app (but caller short-circuits earlier)",
			app:  appFixture(), method: "GET", path: "/healthz",
			wantAllow: true,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Decide(c.app, c.method, c.path, c.body)
			if c.wantAllow {
				if !got.Allow {
					t.Fatalf("want allow, got deny: %+v", got)
				}
				return
			}
			if got.Allow {
				t.Fatalf("want deny status=%d reason=%s, got allow", c.wantStatus, c.wantDenyReason)
			}
			if got.Status != c.wantStatus {
				t.Errorf("status: want %d, got %d", c.wantStatus, got.Status)
			}
			if got.DenyReason != c.wantDenyReason {
				t.Errorf("deny_reason: want %q, got %q", c.wantDenyReason, got.DenyReason)
			}
		})
	}
}
