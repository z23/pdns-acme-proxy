// Package auth implements per-app API-key lookup and the per-request
// authorization decision. Decide is pure: no I/O, no clock, no globals.
package auth

import (
	"crypto/subtle"
	"encoding/json"
	"strings"

	"github.com/z23/pdns-acme-proxy/internal/config"
)

// Deny reasons (also the values emitted in the structured log).
const (
	ReasonUnknownKey         = "unknown_key"
	ReasonEndpointNotAllowed = "endpoint_not_supported"
	ReasonRecordNotAllowed   = "record_not_allowed"
	ReasonMalformedBody      = "malformed_body"
)

// Decision is the pure outcome of evaluating a request against an app's scope.
// When Allow is true, Status/DenyReason/Message are zero-valued.
type Decision struct {
	Allow      bool
	Status     int
	DenyReason string
	Message    string
}

func allow() Decision { return Decision{Allow: true} }

func deny(status int, reason, message string) Decision {
	return Decision{Status: status, DenyReason: reason, Message: message}
}

// LookupApp returns the app whose key matches presentedKey, using
// constant-time comparison. Returns nil if no app matches.
func LookupApp(apps []config.App, presentedKey string) *config.App {
	var match *config.App
	for i := range apps {
		// subtle.ConstantTimeCompare returns 0 when lengths differ, so we
		// still scan all apps to keep timing constant w.r.t. number of apps.
		if subtle.ConstantTimeCompare([]byte(apps[i].Key), []byte(presentedKey)) == 1 {
			match = &apps[i]
		}
	}
	return match
}

// Decide evaluates an authenticated request against the app's allowed_records.
// app == nil ⇒ 401. body is required for PATCH; otherwise ignored.
//
// Endpoints handled:
//
//	GET  /api                                                   → allow
//	     (PowerDNS API version discovery; served locally by proxy)
//	GET  /api/v1/servers/localhost/zones                    → allow
//	GET  /api/v1/servers/localhost/zones/{zone_id}           → allow if any
//	     allowed record name is within zone_id (suffix match)
//	PATCH /api/v1/servers/localhost/zones/{zone_id}          → parse body,
//	     every rrset must be in allowed_records (all-or-nothing)
//	PUT  /api/v1/servers/localhost/zones/{zone_id}/notify    → allow if any
//	     allowed record name is within zone_id
//	GET  /healthz                                            → callers should
//	     short-circuit before reaching Decide; included here as allow
//	anything else                                            → 403
func Decide(app *config.App, method, path string, body []byte) Decision {
	if app == nil {
		return deny(401, ReasonUnknownKey, "invalid api key")
	}

	if method == "GET" && path == "/healthz" {
		return allow()
	}
	if IsAPIDiscovery(method, path) {
		return allow()
	}

	if path == zonesBase && method == "GET" {
		return allow()
	}

	if zoneID, ok := NotifyZoneIDFromPath(path); ok {
		if method != "PUT" {
			return deny(403, ReasonEndpointNotAllowed, "endpoint not supported")
		}
		if zoneInScope(app, zoneID) {
			return allow()
		}
		return deny(403, ReasonRecordNotAllowed, "no records in this zone are in your scope")
	}

	if zoneID, ok := ZoneIDFromPath(path); ok {
		switch method {
		case "GET":
			if zoneInScope(app, zoneID) {
				return allow()
			}
			return deny(403, ReasonRecordNotAllowed, "no records in this zone are in your scope")
		case "PATCH":
			return decidePatch(app, body)
		default:
			return deny(403, ReasonEndpointNotAllowed, "endpoint not supported")
		}
	}

	return deny(403, ReasonEndpointNotAllowed, "endpoint not supported")
}

// IsAPIDiscovery reports whether method and path identify the exact PowerDNS
// API version-discovery request used by lego. The proxy serves this response
// locally because it exposes a fixed, deliberately limited v1 API surface.
func IsAPIDiscovery(method, path string) bool {
	return method == "GET" && path == "/api"
}

// zonesBase is the pdns zones collection path. ZoneIDFromPath and Decide share
// it so the zone-by-id segmentation cannot drift from the response-filtering
// path predicate in the proxy package.
const zonesBase = "/api/v1/servers/localhost/zones"

// NotifyZoneIDFromPath reports whether path is the exact zone notify
// subresource and, if so, returns the normalized zone id. It deliberately
// rejects any other zone subresource or additional path segment.
func NotifyZoneIDFromPath(path string) (zoneID string, ok bool) {
	const suffix = "/notify"
	if !strings.HasPrefix(path, zonesBase+"/") {
		return "", false
	}
	rest := strings.TrimPrefix(path, zonesBase+"/")
	id, found := strings.CutSuffix(rest, suffix)
	if !found {
		return "", false
	}
	if id == "" || strings.ContainsRune(id, '/') {
		return "", false
	}
	id = normalizeZoneID(id)
	if id == "" || id == "." {
		return "", false
	}
	return id, true
}

// ZoneIDFromPath reports whether path is a bare zone-by-id request
// (/api/v1/servers/localhost/zones/{zone_id} with no further segment) and, if
// so, returns the normalized zone id. The collection path (.../zones) and any
// sub-resource (.../zones/{id}/export) return ok=false. A degenerate empty or
// root (".") zone id also returns ok=false so callers deny it — an empty id
// would otherwise match every record via the trailing-dot suffix check.
func ZoneIDFromPath(path string) (zoneID string, ok bool) {
	if !strings.HasPrefix(path, zonesBase+"/") {
		return "", false
	}
	id := strings.TrimPrefix(path, zonesBase+"/")
	if strings.ContainsRune(id, '/') {
		return "", false
	}
	id = normalizeZoneID(id)
	if id == "" || id == "." {
		return "", false
	}
	return id, true
}

// normalizeZoneID applies the same lowercase + trailing-dot normalization used
// for record names. The path segment handed to Decide is r.URL.Path, which
// net/http has already URL-decoded once; we must NOT decode again, or auth
// would evaluate a different zone string than the one forwarded upstream.
func normalizeZoneID(s string) string {
	return config.NormalizeName(s)
}

func zoneInScope(app *config.App, zoneID string) bool {
	for _, r := range app.AllowedRecords {
		// r.Name is already normalized at config load.
		if r.Name == zoneID || strings.HasSuffix(r.Name, "."+zoneID) {
			return true
		}
	}
	return false
}

// patchBody is the minimal shape of a pdns zone PATCH request body.
// We accept additional fields (KnownFields is off) so that future pdns
// versions don't break us; we only look at rrsets.
type patchBody struct {
	RRSets []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"rrsets"`
}

func decidePatch(app *config.App, body []byte) Decision {
	var pb patchBody
	if err := json.Unmarshal(body, &pb); err != nil {
		return deny(400, ReasonMalformedBody, "malformed JSON body")
	}
	if len(pb.RRSets) == 0 {
		return deny(400, ReasonMalformedBody, "rrsets must not be empty")
	}
	for _, rs := range pb.RRSets {
		name := config.NormalizeName(rs.Name)
		recType := strings.ToUpper(strings.TrimSpace(rs.Type))
		if !RecordAllowed(app, name, recType) {
			return deny(403, ReasonRecordNotAllowed,
				"record not allowed: "+name+" "+recType)
		}
	}
	return allow()
}

// RecordAllowed reports whether (name, recType) is in the app's allowed_records.
// Both arguments must already be normalized by the caller (config.NormalizeName
// for the name, uppercased+trimmed type), matching how config stores them. The
// proxy reuses this to filter GET-zone responses with the exact same matching
// the PATCH gate uses.
func RecordAllowed(app *config.App, name, recType string) bool {
	for _, r := range app.AllowedRecords {
		if r.Name == name && r.Type == recType {
			return true
		}
	}
	return false
}
