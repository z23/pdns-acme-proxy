package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/z23/pdns-acme-proxy/internal/config"
)

const (
	app1Key    = "app1-secret-key-at-least-32-chars"
	app2Key    = "app2-secret-key-at-least-32-chars"
	masterKey  = "the-real-pdns-master-key-xyz-1234"
	app1Record = "_acme-challenge.app1.example.com."
	app2Record = "_acme-challenge.app2.example.com."
)

func twoAppConfig(upstreamURL string) *config.Config {
	c := &config.Config{
		Listen:   "127.0.0.1:0",
		Upstream: config.Upstream{URL: upstreamURL, MasterKey: masterKey},
		LogLevel: "info",
		Apps: []config.App{
			{
				Name: "app1", Key: app1Key,
				AllowedRecords: []config.AllowedRecord{{Name: app1Record, Type: "TXT"}},
			},
			{
				Name: "app2", Key: app2Key,
				AllowedRecords: []config.AllowedRecord{{Name: app2Record, Type: "TXT"}},
			},
		},
	}
	config.NormalizeFQDNs(c)
	return c
}

// upstreamStub captures everything the proxy forwarded.
type upstreamStub struct {
	server         *httptest.Server
	hits           atomic.Int32
	lastBody       atomic.Value // []byte
	lastHeaders    atomic.Value // http.Header
	lastMethod     atomic.Value // string
	lastRequestURI atomic.Value // string
	respond        func(w http.ResponseWriter, r *http.Request)
}

func newUpstream(t *testing.T) *upstreamStub {
	t.Helper()
	u := &upstreamStub{}
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		u.lastMethod.Store(r.Method)
		u.lastRequestURI.Store(r.URL.RequestURI())
		b, _ := io.ReadAll(r.Body)
		u.lastBody.Store(append([]byte(nil), b...))
		u.lastHeaders.Store(r.Header.Clone())
		u.respond(w, r)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func (u *upstreamStub) Hits() int        { return int(u.hits.Load()) }
func (u *upstreamStub) LastBody() []byte { v, _ := u.lastBody.Load().([]byte); return v }
func (u *upstreamStub) LastHeaders() http.Header {
	v, _ := u.lastHeaders.Load().(http.Header)
	return v
}
func (u *upstreamStub) LastMethod() string {
	v, _ := u.lastMethod.Load().(string)
	return v
}
func (u *upstreamStub) LastRequestURI() string {
	v, _ := u.lastRequestURI.Load().(string)
	return v
}

func newServerHarness(t *testing.T, upstreamURL string) *Server {
	t.Helper()
	cfg := twoAppConfig(upstreamURL)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	s, err := New(cfg, logger)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func patchBody(rrsets ...[2]string) []byte {
	type rrset struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	type body struct {
		RRSets []rrset `json:"rrsets"`
	}
	var b body
	for _, r := range rrsets {
		b.RRSets = append(b.RRSets, rrset{Name: r[0], Type: r[1]})
	}
	out, _ := json.Marshal(b)
	return out
}

func do(t *testing.T, h http.Handler, method, path string, key string, body []byte) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func TestProxy_APIDiscovery_AuthenticatedAndLocal(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), http.MethodGet, "/api", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body = %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	var versions []struct {
		URL     string `json:"url"`
		Version int    `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&versions); err != nil {
		t.Fatalf("decode discovery response: %v", err)
	}
	if len(versions) != 1 || versions[0].URL != "/api/v1" || versions[0].Version != 1 {
		t.Errorf("versions = %+v, want [{URL:/api/v1 Version:1}]", versions)
	}
	if u.Hits() != 0 {
		t.Errorf("discovery must be served locally; upstream hits = %d", u.Hits())
	}
}

func TestProxy_APIDiscovery_LogsLocalSuccess(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	u := newUpstream(t)
	s, err := New(twoAppConfig(u.server.URL), logger)
	if err != nil {
		t.Fatal(err)
	}

	resp := do(t, s.Handler(), http.MethodGet, "/api", app1Key, nil)
	_ = resp.Body.Close()

	var event struct {
		App        string `json:"app"`
		Status     int    `json:"status"`
		DenyReason string `json:"deny_reason"`
	}
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatalf("decode request log: %v\n%s", err, logs.Bytes())
	}
	if event.App != "app1" || event.Status != http.StatusOK || event.DenyReason != "" {
		t.Errorf("request log = %+v, want app1/200 with no denial", event)
	}
}

func TestProxy_APIDiscovery_RequiresValidKey(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	for _, key := range []string{"", "not-a-real-key"} {
		resp := do(t, s.Handler(), http.MethodGet, "/api", key, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("key %q: status = %d, want 401", key, resp.StatusCode)
		}
	}
	if u.Hits() != 0 {
		t.Errorf("unauthorized discovery must not call upstream; hits = %d", u.Hits())
	}
}

func TestProxy_APIDiscovery_NearbyRoutesRemainDenied(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	tests := []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/api"},
		{method: http.MethodHead, path: "/api"},
		{method: http.MethodGet, path: "/api/"},
		{method: http.MethodGet, path: "/api/foo"},
		{method: http.MethodGet, path: "/api/v1"},
		{method: http.MethodGet, path: "/api/v1/api"},
		{method: http.MethodGet, path: "/api/v1/servers/localhost"},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			resp := do(t, s.Handler(), tt.method, tt.path, app1Key, nil)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("status = %d, want 403", resp.StatusCode)
			}
		})
	}
	if u.Hits() != 0 {
		t.Errorf("denied discovery-adjacent routes must not call upstream; hits = %d", u.Hits())
	}
}

func TestProxy_Notify_InScopeForwardedWithoutBody(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	path := "/api/v1/servers/localhost/zones/example.com./notify"

	resp := do(t, s.Handler(), http.MethodPut, path, app1Key, []byte("must not be forwarded"))
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body = %s", resp.StatusCode, body)
	}
	if u.Hits() != 1 {
		t.Fatalf("upstream hits = %d, want 1", u.Hits())
	}
	if got := u.LastMethod(); got != http.MethodPut {
		t.Errorf("upstream method = %q, want PUT", got)
	}
	if got := u.LastRequestURI(); got != path {
		t.Errorf("upstream request URI = %q, want %q", got, path)
	}
	if got := u.LastHeaders().Get("X-API-Key"); got != masterKey {
		t.Errorf("upstream X-API-Key = %q, want master key", got)
	}
	if got := u.LastBody(); len(got) != 0 {
		t.Errorf("upstream received %d body bytes, want 0", len(got))
	}
	if cl := u.LastHeaders().Get("Content-Length"); cl != "" && cl != "0" {
		t.Errorf("upstream Content-Length = %q, want empty or 0", cl)
	}
}

func TestProxy_Notify_UpstreamValidationErrorPassedThrough(t *testing.T) {
	const upstreamError = `{"error":"Cannot notify this zone"}`
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, upstreamError)
	}
	s := newServerHarness(t, u.server.URL)

	resp := do(t, s.Handler(), http.MethodPut,
		"/api/v1/servers/localhost/zones/example.com./notify", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(body)) != upstreamError {
		t.Errorf("body = %s, want %s", body, upstreamError)
	}
}

func TestProxy_Notify_DeniedRequestsNeverReachUpstream(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		key    string
		status int
	}{
		{
			name: "unknown key", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/example.com./notify",
			key:  "not-a-real-key", status: http.StatusUnauthorized,
		},
		{
			name: "zone out of scope", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/other.com./notify",
			key:  app1Key, status: http.StatusForbidden,
		},
		{
			name: "wrong method", method: http.MethodGet,
			path: "/api/v1/servers/localhost/zones/example.com./notify",
			key:  app1Key, status: http.StatusForbidden,
		},
		{
			name: "query string", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/example.com./notify?unexpected=1",
			key:  app1Key, status: http.StatusForbidden,
		},
		{
			name: "empty query string", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/example.com./notify?",
			key:  app1Key, status: http.StatusForbidden,
		},
		{
			name: "trailing slash", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/example.com./notify/",
			key:  app1Key, status: http.StatusForbidden,
		},
		{
			name: "rectify", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/example.com./rectify",
			key:  app1Key, status: http.StatusForbidden,
		},
		{
			name: "bare zone put", method: http.MethodPut,
			path: "/api/v1/servers/localhost/zones/example.com.",
			key:  app1Key, status: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := newUpstream(t)
			s := newServerHarness(t, u.server.URL)
			resp := do(t, s.Handler(), tt.method, tt.path, tt.key, nil)
			_ = resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			if u.Hits() != 0 {
				t.Errorf("denied request reached upstream; hits = %d", u.Hits())
			}
		})
	}
}

func TestProxy_ValidKeyAllowedPATCH_ForwardsWithMasterKey(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	body := patchBody([2]string{app1Record, "TXT"})

	resp := do(t, s.Handler(), "PATCH",
		"/api/v1/servers/localhost/zones/example.com.", app1Key, body)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 200 {
		respBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d, body %s", resp.StatusCode, respBody)
	}
	if u.Hits() != 1 {
		t.Fatalf("upstream hits = %d, want 1", u.Hits())
	}
	if got := u.LastHeaders().Get("X-API-Key"); got != masterKey {
		t.Errorf("upstream X-API-Key = %q, want master key", got)
	}
	if !bytes.Equal(u.LastBody(), body) {
		t.Errorf("upstream body mismatch:\ngot:  %s\nwant: %s", u.LastBody(), body)
	}
}

func TestProxy_UnknownKey_Returns401_UpstreamNotCalled(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", "not-a-real-key", nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 401 {
		t.Fatalf("status %d, want 401", resp.StatusCode)
	}
	if u.Hits() != 0 {
		t.Fatalf("upstream should not have been called: hits=%d", u.Hits())
	}
}

// readCounter wraps a body and counts how many bytes were read, so we can
// assert that an unauth'd PATCH body is never consumed.
type readCounter struct {
	r    io.Reader
	read int
}

func (rc *readCounter) Read(p []byte) (int, error) {
	n, err := rc.r.Read(p)
	rc.read += n
	return n, err
}

func TestProxy_UnknownKeyPATCH_BodyNotRead(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	body := patchBody([2]string{app1Record, "TXT"})
	rc := &readCounter{r: bytes.NewReader(body)}

	req := httptest.NewRequest("PATCH",
		"/api/v1/servers/localhost/zones/example.com.", rc)
	req.Header.Set("X-API-Key", "not-a-real-key")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 401 {
		t.Fatalf("status %d, want 401", resp.StatusCode)
	}
	if rc.read != 0 {
		t.Errorf("unauth'd PATCH body should not be read; got %d bytes consumed", rc.read)
	}
	if u.Hits() != 0 {
		t.Errorf("upstream should not have been called")
	}
}

func TestProxy_DisallowedRRset_Returns403_UpstreamNotCalled(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	body := patchBody([2]string{app2Record, "TXT"}) // app1 attempting app2's record

	resp := do(t, s.Handler(), "PATCH",
		"/api/v1/servers/localhost/zones/example.com.", app1Key, body)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 403 {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if u.Hits() != 0 {
		t.Fatalf("upstream should not have been called: hits=%d", u.Hits())
	}
}

func TestProxy_PartialBadRRset_NoPartialForward(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	body := patchBody(
		[2]string{app1Record, "TXT"}, // ok
		[2]string{app2Record, "TXT"}, // bad
	)
	resp := do(t, s.Handler(), "PATCH",
		"/api/v1/servers/localhost/zones/example.com.", app1Key, body)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 403 {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if u.Hits() != 0 {
		t.Fatalf("upstream should not have been called: hits=%d", u.Hits())
	}
}

func TestProxy_UnsupportedPath_Returns403_UpstreamNotCalled(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/cryptokeys", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 403 {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if u.Hits() != 0 {
		t.Errorf("upstream should not have been called")
	}
}

func TestProxy_Upstream500_Returns502(t *testing.T) {
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}
	s := newServerHarness(t, u.server.URL)
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()
	// Spec: "Upstream returns 500 → proxy returns 502". But ReverseProxy passes
	// through 5xx responses by default; only transport errors hit ErrorHandler.
	// To meet the spec we rewrite 5xx in ModifyResponse.
	if resp.StatusCode != 502 {
		t.Fatalf("status %d, want 502 (upstream returned 500)", resp.StatusCode)
	}
}

func TestProxy_Upstream5xx_StaleEntityHeadersScrubbed(t *testing.T) {
	u := newUpstream(t)
	u.respond = func(w http.ResponseWriter, r *http.Request) {
		// Pretend upstream advertised a compressed, cacheable error.
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("ETag", `"upstream-etag"`)
		w.Header().Set("Last-Modified", "Wed, 14 May 2026 00:00:00 GMT")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("not really gzipped"))
	}
	s := newServerHarness(t, u.server.URL)
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 502 {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	for _, h := range []string{"Content-Encoding", "ETag", "Last-Modified"} {
		if got := resp.Header.Get(h); got != "" {
			t.Errorf("stale header %s leaked through: %q", h, got)
		}
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	body, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(body, []byte(`"error"`)) {
		t.Errorf("body looks wrong: %s", body)
	}
}

func TestProxy_UpstreamUnreachable_Returns502(t *testing.T) {
	// Use a known-closed upstream URL.
	s := newServerHarness(t, "http://127.0.0.1:1") // port 1 should refuse
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 502 {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
}

func TestProxy_UpstreamResponseHeaderTimeout(t *testing.T) {
	// Upstream accepts the connection but never sends headers — must trip
	// ResponseHeaderTimeout and surface as 502 within a few seconds.
	stallCh := make(chan struct{})
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-stallCh
	}))
	// Cleanup is LIFO. Register stallSrv.Close first so it runs second; the
	// stall channel must be closed *before* Close() waits for handlers.
	t.Cleanup(stallSrv.Close)
	t.Cleanup(func() { close(stallCh) })

	// Build a server with a *short* response-header timeout so the test is fast.
	cfg := twoAppConfig(stallSrv.URL)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	s, err := New(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the proxy's Transport with a short-timeout one.
	tr := NewUpstreamTransport()
	tr.ResponseHeaderTimeout = 200 * time.Millisecond
	s.rp.Transport = tr

	start := time.Now()
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != 502 {
		t.Fatalf("status %d, want 502 (stalled upstream should time out)", resp.StatusCode)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("request took too long (%v) — timeout not firing", elapsed)
	}
}

func TestProxy_ReloadConfig_NewRulesTakeEffect(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	h := s.Handler()

	// app1 works initially.
	resp := do(t, h, "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("initial app1 should be 200, got %d", resp.StatusCode)
	}

	// Reload removing app1.
	next := twoAppConfig(u.server.URL)
	next.Apps = next.Apps[1:] // drop app1
	if err := s.ReloadConfig(next); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	resp = do(t, h, "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("after reload, app1 should be 401, got %d", resp.StatusCode)
	}
	// app2 should still work.
	resp = do(t, h, "GET", "/api/v1/servers/localhost/zones", app2Key, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("app2 should still be 200, got %d", resp.StatusCode)
	}
}

func TestProxy_ReloadConfig_RefusesListenChange(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	next := twoAppConfig(u.server.URL)
	next.Listen = "127.0.0.1:9999"
	err := s.ReloadConfig(next)
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("expected listen-change refusal, got %v", err)
	}
}

func TestProxy_Healthz_NoAuth_NoUpstream(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	resp := do(t, s.Handler(), "GET", "/healthz", "", nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if u.Hits() != 0 {
		t.Errorf("upstream should not have been called for /healthz")
	}
}

func TestProxy_InboundAPIKeyHeaderStripped(t *testing.T) {
	// Belt-and-braces: even if someone sends multiple X-API-Key headers, the
	// outbound one must be exactly the master key.
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	req := httptest.NewRequest("GET", "/api/v1/servers/localhost/zones", nil)
	req.Header.Set("X-API-Key", app1Key)
	req.Header.Add("X-API-Key", "extra-junk")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	headers := u.LastHeaders().Values("X-API-Key")
	if len(headers) != 1 || headers[0] != masterKey {
		t.Errorf("upstream X-API-Key headers = %v, want exactly [masterKey]", headers)
	}
}

func TestProxy_RequestIDPassthrough(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	req := httptest.NewRequest("GET", "/api/v1/servers/localhost/zones", nil)
	req.Header.Set("X-API-Key", app1Key)
	req.Header.Set("X-Request-Id", "abc-123")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	if got := resp.Header.Get("X-Request-Id"); got != "abc-123" {
		t.Errorf("response X-Request-Id = %q, want abc-123", got)
	}
	if got := u.LastHeaders().Get("X-Request-Id"); got != "abc-123" {
		t.Errorf("upstream X-Request-Id = %q, want abc-123", got)
	}
}

func TestProxy_RequestIDGeneratedWhenAbsent(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)
	resp := do(t, s.Handler(), "GET", "/api/v1/servers/localhost/zones", app1Key, nil)
	defer func() { _ = resp.Body.Close() }()
	got := resp.Header.Get("X-Request-Id")
	if len(got) != 36 || strings.Count(got, "-") != 4 {
		t.Errorf("generated request id looks wrong: %q", got)
	}
}

func TestProxy_LogsContainNoAPIKey(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	u := newUpstream(t)
	cfg := twoAppConfig(u.server.URL)
	s, err := New(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}

	// Trigger a denial (most-likely place a key could leak).
	resp := do(t, s.Handler(), "PATCH", "/api/v1/servers/localhost/zones/example.com.",
		app1Key, patchBody([2]string{app2Record, "TXT"}))
	_ = resp.Body.Close()

	logs := buf.String()
	if strings.Contains(logs, app1Key) || strings.Contains(logs, app2Key) || strings.Contains(logs, masterKey) {
		t.Errorf("logs contain a key value:\n%s", logs)
	}
}

func TestProxy_PATCHBodyTooLarge(t *testing.T) {
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	big := bytes.Repeat([]byte("a"), MaxPatchBodyBytes+1)
	resp := do(t, s.Handler(), "PATCH",
		"/api/v1/servers/localhost/zones/example.com.", app1Key, big)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 400 {
		t.Fatalf("status %d, want 400", resp.StatusCode)
	}
	if u.Hits() != 0 {
		t.Errorf("upstream should not have been called")
	}
}

func TestProxy_NonPATCHBodyDropped(t *testing.T) {
	// A non-PATCH request that carries a body must reach upstream with an empty
	// body and Content-Length 0 — no supported endpoint other than PATCH takes
	// one, so a client cannot stream an uncapped upload through an allowed GET.
	u := newUpstream(t)
	s := newServerHarness(t, u.server.URL)

	big := bytes.Repeat([]byte("x"), 1<<20)
	resp := do(t, s.Handler(), "GET",
		"/api/v1/servers/localhost/zones", app1Key, big)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if u.Hits() != 1 {
		t.Fatalf("upstream hits = %d, want 1", u.Hits())
	}
	if got := u.LastBody(); len(got) != 0 {
		t.Errorf("upstream received %d body bytes, want 0", len(got))
	}
	if cl := u.LastHeaders().Get("Content-Length"); cl != "" && cl != "0" {
		t.Errorf("upstream Content-Length = %q, want empty or 0", cl)
	}
}
