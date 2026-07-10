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
	notifyZoneApp := &config.App{AllowedRecords: []config.AllowedRecord{
		{Name: "_acme-challenge.notify.", Type: "TXT"},
	}}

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
			name: "GET API discovery",
			app:  appFixture(), method: "GET", path: "/api",
			wantAllow: true,
		},
		{
			name: "POST API discovery is unsupported",
			app:  appFixture(), method: "POST", path: "/api",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "HEAD API discovery is unsupported",
			app:  appFixture(), method: "HEAD", path: "/api",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "API discovery trailing slash is unsupported",
			app:  appFixture(), method: "GET", path: "/api/",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "API discovery subpath is unsupported",
			app:  appFixture(), method: "GET", path: "/api/foo",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "versioned API root is unsupported",
			app:  appFixture(), method: "GET", path: "/api/v1",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "misconfigured versioned discovery path is unsupported",
			app:  appFixture(), method: "GET", path: "/api/v1/api",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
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
			// net/http decodes r.URL.Path once before Decide sees it, so a
			// literal %2E only reaches Decide via a double-encoded (%252E)
			// request. auth must NOT decode again — it treats the segment
			// as-is, so this is out of scope and denied. Guards the
			// parser-differential fixed by dropping the second PathUnescape.
			name: "GET zone with literal percent-escape is not decoded by auth",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/example.com%2E",
			wantStatus: 403, wantDenyReason: ReasonRecordNotAllowed,
		},
		{
			name: "GET zone with empty id (trailing slash) ⇒ endpoint not supported",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "PATCH zone with empty id (trailing slash) ⇒ endpoint not supported",
			app:  appFixture(), method: "PATCH", path: "/api/v1/servers/localhost/zones/",
			body:       patch([2]string{"_acme-challenge.app1.example.com.", "TXT"}),
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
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
			name: "PUT notify for zone in scope",
			app:  appFixture(), method: "PUT", path: "/api/v1/servers/localhost/zones/example.com./notify",
			wantAllow: true,
		},
		{
			name: "PUT notify accepts normalized zone id",
			app:  appFixture(), method: "PUT", path: "/api/v1/servers/localhost/zones/EXAMPLE.COM/notify",
			wantAllow: true,
		},
		{
			name: "PUT notify for zone out of scope",
			app:  appFixture(), method: "PUT", path: "/api/v1/servers/localhost/zones/other.com./notify",
			wantStatus: 403, wantDenyReason: ReasonRecordNotAllowed,
		},
		{
			name: "GET notify is unsupported",
			app:  appFixture(), method: "GET", path: "/api/v1/servers/localhost/zones/example.com./notify",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "PUT notify trailing slash is unsupported",
			app:  appFixture(), method: "PUT", path: "/api/v1/servers/localhost/zones/example.com./notify/",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "PUT rectify remains unsupported",
			app:  appFixture(), method: "PUT", path: "/api/v1/servers/localhost/zones/example.com./rectify",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "GET bare zone named notify remains a zone request",
			app:  notifyZoneApp, method: "GET", path: "/api/v1/servers/localhost/zones/notify",
			wantAllow: true,
		},
		{
			name: "PATCH bare zone named notify remains a zone request",
			app:  notifyZoneApp, method: "PATCH", path: "/api/v1/servers/localhost/zones/notify",
			body:      patch([2]string{"_acme-challenge.notify.", "TXT"}),
			wantAllow: true,
		},
		{
			name: "PUT bare zone named notify remains unsupported",
			app:  notifyZoneApp, method: "PUT", path: "/api/v1/servers/localhost/zones/notify",
			wantStatus: 403, wantDenyReason: ReasonEndpointNotAllowed,
		},
		{
			name: "PUT notify subresource for zone named notify remains allowed",
			app:  notifyZoneApp, method: "PUT", path: "/api/v1/servers/localhost/zones/notify/notify",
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

func TestNotifyZoneIDFromPath(t *testing.T) {
	cases := []struct {
		path   string
		wantID string
		wantOK bool
	}{
		{"/api/v1/servers/localhost/zones/example.com./notify", "example.com.", true},
		{"/api/v1/servers/localhost/zones/example.com/notify", "example.com.", true},
		{"/api/v1/servers/localhost/zones/EXAMPLE.COM/notify", "example.com.", true},
		{"/api/v1/servers/localhost/zones/example.com./notify/", "", false},
		{"/api/v1/servers/localhost/zones/example.com./rectify", "", false},
		{"/api/v1/servers/localhost/zones/example.com./nested/notify", "", false},
		{"/api/v1/servers/localhost/zones//notify", "", false},
		{"/api/v1/servers/localhost/zones/./notify", "", false},
		{"/api/v1/servers/localhost/zones/notify", "", false},
		{"/api/v1/servers/localhost/zones/notify/notify", "notify.", true},
		{"/api/v1/servers/localhost/zones/example.com.", "", false},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			id, ok := NotifyZoneIDFromPath(c.path)
			if ok != c.wantOK || id != c.wantID {
				t.Errorf("NotifyZoneIDFromPath(%q) = (%q, %v), want (%q, %v)", c.path, id, ok, c.wantID, c.wantOK)
			}
		})
	}
}

func TestZoneIDFromPath(t *testing.T) {
	cases := []struct {
		path   string
		wantID string
		wantOK bool
	}{
		{"/api/v1/servers/localhost/zones", "", false}, // collection, not by-id
		{"/api/v1/servers/localhost/zones/example.com.", "example.com.", true},
		{"/api/v1/servers/localhost/zones/example.com", "example.com.", true}, // normalized trailing dot
		{"/api/v1/servers/localhost/zones/", "", false},                       // empty id
		{"/api/v1/servers/localhost/zones/.", "", false},                      // root id
		{"/api/v1/servers/localhost/zones/example.com./export", "", false},    // sub-resource
		{"/healthz", "", false},
		{"/api/v1/servers/localhost/cryptokeys", "", false},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			id, ok := ZoneIDFromPath(c.path)
			if ok != c.wantOK || id != c.wantID {
				t.Errorf("ZoneIDFromPath(%q) = (%q, %v), want (%q, %v)", c.path, id, ok, c.wantID, c.wantOK)
			}
		})
	}
}

func TestRecordAllowed(t *testing.T) {
	app := appFixture()
	cases := []struct {
		name, recType string
		want          bool
	}{
		{"_acme-challenge.app1.example.com.", "TXT", true},
		{"_acme-challenge.www.app1.example.com.", "TXT", true},
		{"_acme-challenge.app1.example.com.", "A", false},   // wrong type
		{"_acme-challenge.app2.example.com.", "TXT", false}, // wrong name
		{"example.com.", "TXT", false},                      // parent zone, not a record
	}
	for _, c := range cases {
		if got := RecordAllowed(app, c.name, c.recType); got != c.want {
			t.Errorf("RecordAllowed(%q, %q) = %v, want %v", c.name, c.recType, got, c.want)
		}
	}
}
