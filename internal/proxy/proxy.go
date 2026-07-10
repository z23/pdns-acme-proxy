// Package proxy implements the HTTP handler, reverse proxy, and hot-reload.
package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/z23/pdns-acme-proxy/internal/auth"
	"github.com/z23/pdns-acme-proxy/internal/config"
	"github.com/z23/pdns-acme-proxy/internal/logging"
)

// MaxPatchBodyBytes caps the size of an inbound PATCH body. Anything larger is
// rejected with 400 malformed_body before any upstream call.
const MaxPatchBodyBytes = 1 << 20 // 1 MiB

// Upstream HTTP-client timeouts. PowerDNS on loopback should answer in
// milliseconds; these are generous ceilings, not normal-case latencies.
const (
	UpstreamDialTimeout     = 5 * time.Second
	UpstreamResponseTimeout = 10 * time.Second
	UpstreamIdleConnTimeout = 90 * time.Second
	UpstreamTLSHandshake    = 5 * time.Second
	UpstreamExpectContinue  = 1 * time.Second
)

// NewUpstreamTransport returns an *http.Transport with timeout limits suitable
// for an on-host PowerDNS. Exported so cmd/ can override if needed.
func NewUpstreamTransport() *http.Transport {
	return &http.Transport{
		// No Proxy: the upstream is always the configured loopback pdns.
		// Honoring HTTP_PROXY/HTTPS_PROXY from the environment would silently
		// misroute the master-key'd request through a corporate proxy.
		DialContext: (&net.Dialer{
			Timeout:   UpstreamDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns: 100,
		// Single upstream host; the default per-host cap of 2 would throttle
		// idle-connection reuse under concurrency.
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       UpstreamIdleConnTimeout,
		TLSHandshakeTimeout:   UpstreamTLSHandshake,
		ExpectContinueTimeout: UpstreamExpectContinue,
		ResponseHeaderTimeout: UpstreamResponseTimeout,
		ForceAttemptHTTP2:     true,
	}
}

// Server is the long-lived HTTP server. Config is held in an atomic.Pointer so
// SIGHUP can swap it without locking the request path.
type Server struct {
	cfg    atomic.Pointer[config.Config]
	logger *slog.Logger
	rp     *httputil.ReverseProxy
}

type apiVersion struct {
	URL     string `json:"url"`
	Version int    `json:"version"`
}

// New constructs a Server with the given initial config and logger.
func New(cfg *config.Config, logger *slog.Logger) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	upstreamURL, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return nil, fmt.Errorf("parse upstream url: %w", err)
	}
	s := &Server{logger: logger}
	s.cfg.Store(cfg)

	s.rp = &httputil.ReverseProxy{
		Transport: NewUpstreamTransport(),
		Rewrite: func(pr *httputil.ProxyRequest) {
			cur := s.cfg.Load()
			pr.SetURL(upstreamURL)
			pr.Out.Header.Set("X-API-Key", cur.Upstream.MasterKey)
			// Let the transport own content negotiation: with no inbound
			// Accept-Encoding it transparently gzips and decodes, so
			// ModifyResponse always sees a decoded body it can filter. Dropping
			// any inbound value also stops a client smuggling e.g. "br" to
			// hand us an undecodable zone body.
			pr.Out.Header.Del("Accept-Encoding")
			if rl := logging.FromContext(pr.In.Context()); rl != nil {
				pr.Out.Header.Set("X-Request-Id", rl.ID)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			switch {
			case resp.StatusCode >= 500:
				logger.LogAttrs(resp.Request.Context(), slog.LevelWarn, "upstream 5xx",
					slog.Int("upstream_status", resp.StatusCode))
				_ = resp.Body.Close()
				body := []byte(`{"error":"upstream returned an unexpected error"}`)
				// Drop *all* upstream headers — Content-Encoding, ETag,
				// Trailer, etc. all describe a body we're about to replace.
				// Build a fresh header set with only what we want.
				resp.Header = http.Header{
					"Content-Type":   []string{"application/json"},
					"Content-Length": []string{fmt.Sprintf("%d", len(body))},
				}
				resp.Trailer = nil
				resp.StatusCode = http.StatusBadGateway
				resp.Status = http.StatusText(http.StatusBadGateway)
				resp.Body = io.NopCloser(bytes.NewReader(body))
				resp.ContentLength = int64(len(body))
				resp.Uncompressed = true
			case resp.StatusCode == http.StatusOK && isZoneGet(resp.Request):
				// A GET-zone 200 carries every rrset in the zone; filter it down
				// to this app's scope. On any failure, return the error so the
				// ErrorHandler writes a clean 502 — the unfiltered body is never
				// copied to the client (fail closed).
				if err := filterZoneResponse(resp); err != nil {
					logger.LogAttrs(resp.Request.Context(), slog.LevelWarn,
						"zone response filtering failed", slog.String("err", err.Error()))
					return err
				}
			}

			// Defense in depth: the master key is only ever set on the OUTBOUND
			// request and pdns does not echo it, but make certain it can never
			// traverse the response path, on any status.
			scrubResponseSecrets(resp)

			if rl := logging.FromContext(resp.Request.Context()); rl != nil {
				rl.SetStatus(resp.StatusCode)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if rl := logging.FromContext(r.Context()); rl != nil {
				rl.SetStatus(http.StatusBadGateway)
			}
			logger.LogAttrs(r.Context(), slog.LevelWarn, "upstream error",
				slog.String("err", err.Error()))
			writeError(w, http.StatusBadGateway, "upstream unavailable")
		},
	}

	return s, nil
}

// ReloadConfig atomically swaps the config in use. The listen address cannot
// be changed at runtime; if it differs from the current config, the swap is
// refused.
func (s *Server) ReloadConfig(next *config.Config) error {
	cur := s.cfg.Load()
	if next.Listen != cur.Listen {
		return fmt.Errorf("cannot change listen address at runtime (%q → %q): restart required",
			cur.Listen, next.Listen)
	}
	if next.Upstream.URL != cur.Upstream.URL {
		return fmt.Errorf("cannot change upstream.url at runtime (%q → %q): restart required",
			cur.Upstream.URL, next.Upstream.URL)
	}
	s.cfg.Store(next)
	return nil
}

// Config returns the current config snapshot.
func (s *Server) Config() *config.Config { return s.cfg.Load() }

// Handler returns the http.Handler wired with the logging middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/", s.handleAPI)
	return logging.Middleware(s.logger, map[string]bool{"/healthz": true})(mux)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	cur := s.cfg.Load()
	rl := logging.FromContext(r.Context())

	app := auth.LookupApp(cur.Apps, r.Header.Get("X-API-Key"))
	if app == nil {
		// Deny unknown keys before reading any request body: this closes a
		// slowloris vector where an unauth'd client streams a body slowly to
		// pin a goroutine. Decide would 401 anyway, but only after the read.
		d := auth.Decide(nil, r.Method, r.URL.Path, nil)
		s.deny(w, rl, d.Status, d.DenyReason, d.Message)
		return
	}
	if rl != nil {
		rl.SetApp(app.Name)
	}

	var body []byte
	if r.Method == http.MethodPatch {
		limited := http.MaxBytesReader(w, r.Body, MaxPatchBodyBytes)
		b, err := io.ReadAll(limited)
		_ = r.Body.Close()
		if err != nil {
			s.deny(w, rl, 400, auth.ReasonMalformedBody, "request body too large or unreadable")
			return
		}
		body = b
	}

	d := auth.Decide(app, r.Method, r.URL.Path, body)
	if !d.Allow {
		s.deny(w, rl, d.Status, d.DenyReason, d.Message)
		return
	}
	if _, ok := auth.NotifyZoneIDFromPath(r.URL.Path); ok && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		// PowerDNS defines no query parameters for notify. Keep this side-effecting
		// operation exact rather than forwarding an unrecognized variant.
		s.deny(w, rl, http.StatusForbidden, auth.ReasonEndpointNotAllowed, "endpoint not supported")
		return
	}
	if auth.IsAPIDiscovery(r.Method, r.URL.Path) {
		// Advertise the API surface implemented by this proxy rather than
		// forwarding discovery upstream. This keeps discovery stable if a future
		// PowerDNS release advertises a version the proxy does not authorize.
		if rl != nil {
			rl.SetStatus(http.StatusOK)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode([]apiVersion{{URL: "/api/v1", Version: 1}})
		return
	}

	if r.Method == http.MethodPatch {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Del("Transfer-Encoding")
	} else {
		// No supported non-PATCH endpoint takes a body; drop it so a client
		// cannot stream an uncapped body to pdns through an allowed GET.
		r.Body = http.NoBody
		r.ContentLength = 0
		r.Header.Del("Transfer-Encoding")
	}

	// Strip any inbound X-API-Key so we own it via Rewrite.
	r.Header.Del("X-API-Key")

	// Carry the authenticated app into the response path so ModifyResponse can
	// filter a GET-zone response down to this app's allowed_records.
	r = r.WithContext(withApp(r.Context(), app))

	s.rp.ServeHTTP(w, r)
}

func (s *Server) deny(w http.ResponseWriter, rl *logging.ReqLog, status int, reason, message string) {
	if rl != nil {
		rl.SetStatus(status)
		rl.SetDenyReason(reason)
	}
	writeError(w, status, message)
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
