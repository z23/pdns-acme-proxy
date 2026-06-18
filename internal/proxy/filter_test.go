package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// zoneFixture is a realistic pdns GET-zone response: app1's challenge TXT plus
// records belonging to other tenants and zone infrastructure that a scoped key
// must never see.
const zoneFixture = `{
  "id": "example.com.",
  "name": "example.com.",
  "kind": "Native",
  "serial": 2024010100,
  "rrsets": [
    {"name":"example.com.","type":"SOA","ttl":3600,"records":[{"content":"ns1.example.com. hostmaster.example.com. 1 10800 3600 604800 3600","disabled":false}]},
    {"name":"example.com.","type":"NS","ttl":3600,"records":[{"content":"ns1.example.com.","disabled":false}]},
    {"name":"_acme-challenge.app1.example.com.","type":"TXT","ttl":60,"records":[{"content":"\"app1-token\"","disabled":false}],"comments":[]},
    {"name":"_acme-challenge.app2.example.com.","type":"TXT","ttl":60,"records":[{"content":"\"app2-secret-token\"","disabled":false}]},
    {"name":"internal.example.com.","type":"A","ttl":300,"records":[{"content":"10.0.0.5","disabled":false}]}
  ]
}`

const zoneGetPath = "/api/v1/servers/localhost/zones/example.com."

// readBody drains and closes a response body.
func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

func TestProxy_GETZone_FiltersForeignRRSets(t *testing.T) {
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, zoneFixture)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", zoneGetPath, app1Key, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := readBody(t, resp)

	// No other tenant's data may appear anywhere in the response.
	for _, leak := range []string{"app2-secret-token", "app2.example.com", "internal.example.com", "10.0.0.5"} {
		if bytes.Contains(body, []byte(leak)) {
			t.Errorf("leaked %q in filtered response:\n%s", leak, body)
		}
	}

	var zone struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		Serial int64  `json:"serial"`
		RRSets []struct {
			Name    string          `json:"name"`
			Type    string          `json:"type"`
			TTL     int             `json:"ttl"`
			Records json.RawMessage `json:"records"`
			Coms    json.RawMessage `json:"comments"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(body, &zone); err != nil {
		t.Fatalf("filtered body is not valid JSON: %v\n%s", err, body)
	}
	// Top-level zone metadata preserved.
	if zone.ID != "example.com." || zone.Name != "example.com." || zone.Kind != "Native" || zone.Serial != 2024010100 {
		t.Errorf("top-level fields not preserved: %+v", zone)
	}
	// Exactly the one allowed rrset, with inner fields intact.
	if len(zone.RRSets) != 1 {
		t.Fatalf("rrsets len = %d, want 1: %s", len(zone.RRSets), body)
	}
	rs := zone.RRSets[0]
	if rs.Name != app1Record || rs.Type != "TXT" {
		t.Errorf("kept rrset = %s/%s, want %s/TXT", rs.Name, rs.Type, app1Record)
	}
	if rs.TTL != 60 || !bytes.Contains(rs.Records, []byte("app1-token")) || rs.Coms == nil {
		t.Errorf("kept rrset lost inner fields: %+v", rs)
	}
}

func TestProxy_GETZone_AbsentChallenge_EmptyRRSets(t *testing.T) {
	// A zone with no app1 record at all (fresh challenge): the filter must emit
	// an empty array, not null/absent, so libdns reads "record does not exist".
	const noApp1 = `{"name":"example.com.","kind":"Native","rrsets":[
		{"name":"_acme-challenge.app2.example.com.","type":"TXT","records":[]}
	]}`
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, noApp1)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", zoneGetPath, app1Key, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := readBody(t, resp)
	if bytes.Contains(body, []byte("app2")) {
		t.Errorf("leaked app2 data: %s", body)
	}
	var zone struct {
		RRSets *[]json.RawMessage `json:"rrsets"`
	}
	if err := json.Unmarshal(body, &zone); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if zone.RRSets == nil {
		t.Fatalf("rrsets key missing or null, want empty array: %s", body)
	}
	if len(*zone.RRSets) != 0 {
		t.Errorf("rrsets len = %d, want 0", len(*zone.RRSets))
	}
}

func TestProxy_GETZone_UnparseableBody_FailsClosed502(t *testing.T) {
	const garbage = "this is not json and must never reach the client"
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, garbage)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", zoneGetPath, app1Key, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	body := readBody(t, resp)
	if bytes.Contains(body, []byte(garbage)) {
		t.Errorf("unfiltered upstream body leaked through on parse failure: %s", body)
	}
}

func TestProxy_GETZone_UnexpectedContentEncoding_FailsClosed502(t *testing.T) {
	const secret = "compressed-zone-secret"
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		// Brotli is not transparently decoded by net/http's transport, so this
		// survives to ModifyResponse and must trip the fail-closed branch.
		w.Header().Set("Content-Encoding", "br")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, secret)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", zoneGetPath, app1Key, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	body := readBody(t, resp)
	if bytes.Contains(body, []byte(secret)) {
		t.Errorf("encoded body leaked through: %s", body)
	}
}

func TestProxy_GETZone_IdentityContentEncoding_Filtered(t *testing.T) {
	// "identity" is the explicit "no encoding" token; some stacks emit it for
	// uncompressed bodies. It must be treated like an absent header and the
	// body still filtered, not failed closed.
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "Identity")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, zoneFixture)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", zoneGetPath, app1Key, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := readBody(t, resp)
	if bytes.Contains(body, []byte("app2-secret-token")) {
		t.Errorf("foreign rrset leaked through identity-encoded response:\n%s", body)
	}
}

func TestProxy_GETZone_BodyTooLarge_FailsClosed502(t *testing.T) {
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Just over the cap; content is irrelevant since we 502 on size.
		_, _ = w.Write(bytes.Repeat([]byte("x"), MaxZoneBodyBytes+16))
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", zoneGetPath, app1Key, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	_ = readBody(t, resp)
}

func TestProxy_GETZoneList_NotFiltered(t *testing.T) {
	const list = `[{"id":"example.com.","name":"example.com.","kind":"Native"}]`
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, list)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := readBody(t, resp)
	if strings.TrimSpace(string(body)) != list {
		t.Errorf("zone list was modified:\ngot:  %s\nwant: %s", body, list)
	}
}

func TestProxy_PATCH_ResponseNotFiltered(t *testing.T) {
	// A PATCH response is never a zone listing; the filter must not touch it.
	const patchResp = `{"rrsets":[{"name":"_acme-challenge.app2.example.com.","type":"TXT"}]}`
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, patchResp)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "PATCH", zoneGetPath, app1Key,
		patchBody([2]string{app1Record, "TXT"}))
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := readBody(t, resp)
	if strings.TrimSpace(string(body)) != patchResp {
		t.Errorf("PATCH response was modified:\ngot:  %s\nwant: %s", body, patchResp)
	}
}

func TestProxy_XAPIKeyScrubbedFromResponse(t *testing.T) {
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		// Simulate an upstream that (wrongly) echoes the key header back.
		w.Header().Set("X-API-Key", "leaked-master-key")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `[]`)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	_ = readBody(t, resp)
	if got := resp.Header.Get("X-API-Key"); got != "" {
		t.Errorf("X-API-Key leaked to client: %q", got)
	}
}

func TestNewUpstreamTransport_DirectAndPooled(t *testing.T) {
	tr := NewUpstreamTransport()
	if tr.Proxy != nil {
		t.Error("Proxy must be nil so env HTTP_PROXY cannot misroute upstream")
	}
	if tr.MaxIdleConnsPerHost != 100 {
		t.Errorf("MaxIdleConnsPerHost = %d, want 100", tr.MaxIdleConnsPerHost)
	}
}
