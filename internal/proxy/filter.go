package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/z23/pdns-acme-proxy/internal/auth"
	"github.com/z23/pdns-acme-proxy/internal/config"
)

// MaxZoneBodyBytes caps the upstream GET-zone response we will buffer to filter.
// A zone with many rrsets can exceed the 1 MiB PATCH cap, so this is larger; a
// response above it is failed closed rather than streamed through unfiltered.
const MaxZoneBodyBytes = 8 << 20 // 8 MiB

// appCtxKey carries the authenticated *config.App from handleAPI to the
// ReverseProxy's ModifyResponse callback. Mirrors logging's ctxKey pattern.
type appCtxKey struct{}

// withApp attaches app to ctx for retrieval in ModifyResponse.
func withApp(ctx context.Context, app *config.App) context.Context {
	return context.WithValue(ctx, appCtxKey{}, app)
}

// appFromContext retrieves the app attached by withApp, or nil.
func appFromContext(ctx context.Context) *config.App {
	app, _ := ctx.Value(appCtxKey{}).(*config.App)
	return app
}

// zoneObject is the top-level pdns zone shape, but only as far as we touch it.
// rrsets is decoded as raw messages so each kept entry is re-emitted verbatim
// (records, ttl, comments, and any field future pdns versions add), and the
// "rest" map preserves every other top-level field (id, name, kind, serial…).
type zoneObject map[string]json.RawMessage

// rrsetIdentity is the minimal shape we need to authorize a single rrset.
type rrsetIdentity struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// filterZoneRRSets returns body with every rrset NOT in app's allowed_records
// removed, preserving all other top-level zone fields and the full contents of
// kept rrsets. It is the response-side counterpart to the PATCH authorization
// gate: a key only ever sees rrsets it is scoped for.
//
// If the body has no "rrsets" key it is returned unchanged (there is no record
// data to leak). An empty result serializes as "rrsets":[] (not null/absent),
// which is the normal "record does not exist yet" signal libdns expects.
func filterZoneRRSets(app *config.App, body []byte) ([]byte, error) {
	if app == nil {
		return nil, fmt.Errorf("no app in context for zone response filtering")
	}

	var zone zoneObject
	if err := json.Unmarshal(body, &zone); err != nil {
		return nil, fmt.Errorf("parse zone response: %w", err)
	}

	rawRRSets, ok := zone["rrsets"]
	if !ok {
		// No record data present (e.g. a zone listing without rrsets); nothing
		// to filter and nothing to leak.
		return body, nil
	}

	var rrsets []json.RawMessage
	if err := json.Unmarshal(rawRRSets, &rrsets); err != nil {
		return nil, fmt.Errorf("parse zone rrsets: %w", err)
	}

	kept := make([]json.RawMessage, 0, len(rrsets))
	for _, raw := range rrsets {
		var id rrsetIdentity
		if err := json.Unmarshal(raw, &id); err != nil {
			return nil, fmt.Errorf("parse rrset identity: %w", err)
		}
		name := config.NormalizeName(id.Name)
		recType := strings.ToUpper(strings.TrimSpace(id.Type))
		if auth.RecordAllowed(app, name, recType) {
			kept = append(kept, raw)
		}
	}

	keptRaw, err := json.Marshal(kept)
	if err != nil {
		return nil, fmt.Errorf("marshal filtered rrsets: %w", err)
	}
	zone["rrsets"] = keptRaw

	out, err := json.Marshal(zone)
	if err != nil {
		return nil, fmt.Errorf("marshal filtered zone: %w", err)
	}
	return out, nil
}

// isZoneGet reports whether req is a GET of a single zone by id — the only
// response shape that carries other apps' records and thus needs filtering.
func isZoneGet(req *http.Request) bool {
	if req == nil || req.Method != http.MethodGet {
		return false
	}
	_, ok := auth.ZoneIDFromPath(req.URL.Path)
	return ok
}

// filterZoneResponse rewrites a GET-zone response in place so the client sees
// only its app's rrsets. It returns an error (→ ErrorHandler → 502) on any
// condition that would otherwise risk leaking the unfiltered body; on those
// error paths it leaves resp.Body open for the ReverseProxy to close.
func filterZoneResponse(resp *http.Response) error {
	// The transport was asked to hand us a decoded body (Accept-Encoding is
	// stripped outbound). If a real content encoding survives we cannot parse
	// it — fail closed rather than pass the raw body through. "identity" is the
	// explicit "no encoding" token (RFC 9110) that some stacks emit for
	// uncompressed bodies, so treat it like an absent header.
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(strings.TrimSpace(ce), "identity") {
		return fmt.Errorf("unexpected content-encoding %q on zone response", ce)
	}
	app := appFromContext(resp.Request.Context())
	if app == nil {
		return fmt.Errorf("no app in context for zone response")
	}

	limited := io.LimitReader(resp.Body, MaxZoneBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read zone response: %w", err)
	}
	if int64(len(body)) > MaxZoneBodyBytes {
		return fmt.Errorf("zone response exceeds %d bytes", MaxZoneBodyBytes)
	}

	filtered, err := filterZoneRRSets(app, body)
	if err != nil {
		return err
	}

	// Success: free the upstream connection, then swap in the filtered body.
	// The body changed, so drop stale validators and recompute length, mirroring
	// the 5xx branch's header care.
	_ = resp.Body.Close()
	resp.Header.Del("ETag")
	resp.Header.Del("Last-Modified")
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(filtered)))
	resp.Body = io.NopCloser(bytes.NewReader(filtered))
	resp.ContentLength = int64(len(filtered))
	resp.Trailer = nil
	resp.Uncompressed = true
	return nil
}

// scrubResponseSecrets removes any header that could carry the upstream master
// key back to the client. pdns does not echo X-API-Key today; this guarantees
// it on every status, independent of upstream behavior. (Hop-by-hop headers are
// already stripped by the ReverseProxy.)
func scrubResponseSecrets(resp *http.Response) {
	resp.Header.Del("X-API-Key")
}
