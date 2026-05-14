// Package logging provides slog setup and per-request log records.
package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// NewHandler returns a slog.Handler emitting JSON to w at the given level.
// level is parsed case-insensitively from debug|info|warn|error.
func NewHandler(w io.Writer, level string) slog.Handler {
	return slog.NewJSONHandler(w, &slog.HandlerOptions{Level: parseLevel(level)})
}

// NewLogger is a convenience constructor that writes to stdout.
func NewLogger(level string) *slog.Logger {
	return slog.New(NewHandler(os.Stdout, level))
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// ReqLog is the mutable log record attached to each request via context.
// Middleware allocates it; handlers and reverse-proxy callbacks mutate the
// fields they own; one slog event is emitted at end of request.
type ReqLog struct {
	mu         sync.Mutex
	ID         string
	RemoteAddr string
	Method     string
	Path       string
	App        string
	Status     int
	DenyReason string
	Start      time.Time
}

func (r *ReqLog) SetApp(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.App = name
}

func (r *ReqLog) SetStatus(s int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Status = s
}

func (r *ReqLog) SetDenyReason(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.DenyReason = reason
}

// Snapshot returns a copy of the current field values (lock-free for readers).
func (r *ReqLog) Snapshot() ReqLogSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReqLogSnapshot{
		ID: r.ID, RemoteAddr: r.RemoteAddr, Method: r.Method, Path: r.Path,
		App: r.App, Status: r.Status, DenyReason: r.DenyReason, Start: r.Start,
	}
}

type ReqLogSnapshot struct {
	ID, RemoteAddr, Method, Path, App, DenyReason string
	Status                                        int
	Start                                         time.Time
}

type ctxKey struct{}

// WithReqLog attaches r to ctx.
func WithReqLog(ctx context.Context, r *ReqLog) context.Context {
	return context.WithValue(ctx, ctxKey{}, r)
}

// FromContext retrieves the ReqLog attached to ctx, or nil.
func FromContext(ctx context.Context) *ReqLog {
	r, _ := ctx.Value(ctxKey{}).(*ReqLog)
	return r
}

// Middleware allocates a ReqLog, attaches it to the request context, and emits
// one slog event at the end of the request. Skips emission for paths in
// skipLog (used for /healthz).
func Middleware(logger *slog.Logger, skipLog map[string]bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			rl := &ReqLog{
				ID:         resolveRequestID(req),
				RemoteAddr: resolveRemoteAddr(req),
				Method:     req.Method,
				Path:       req.URL.Path,
				Start:      time.Now(),
			}
			ctx := WithReqLog(req.Context(), rl)
			req = req.WithContext(ctx)

			w.Header().Set("X-Request-Id", rl.ID)

			next.ServeHTTP(w, req)

			if skipLog[rl.Path] {
				return
			}
			s := rl.Snapshot()
			logger.LogAttrs(ctx, slog.LevelInfo, "request",
				slog.String("request_id", s.ID),
				slog.String("remote_addr", s.RemoteAddr),
				slog.String("method", s.Method),
				slog.String("path", s.Path),
				slog.String("app", s.App),
				slog.Int("status", s.Status),
				slog.Int64("duration_ms", time.Since(s.Start).Milliseconds()),
				slog.String("deny_reason", s.DenyReason),
			)
		})
	}
}

func resolveRequestID(req *http.Request) string {
	if v := req.Header.Get("X-Request-Id"); v != "" {
		return v
	}
	return newRequestID()
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-0000-0000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func resolveRemoteAddr(req *http.Request) string {
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	return req.RemoteAddr
}
