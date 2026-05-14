// Package auth implements per-app API-key lookup and the per-request
// authorization decision. Decide is pure: no I/O, no clock, no globals.
package auth

import (
	"crypto/subtle"
	"encoding/json"
	"net/url"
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
//   GET  /api/v1/servers/localhost/zones                    → allow
//   GET  /api/v1/servers/localhost/zones/{zone_id}           → allow if any
//        allowed record name is within zone_id (suffix match)
//   PATCH /api/v1/servers/localhost/zones/{zone_id}          → parse body,
//        every rrset must be in allowed_records (all-or-nothing)
//   GET  /healthz                                            → callers should
//        short-circuit before reaching Decide; included here as allow
//   anything else                                            → 403
func Decide(app *config.App, method, path string, body []byte) Decision {
	if app == nil {
		return deny(401, ReasonUnknownKey, "invalid api key")
	}

	if method == "GET" && path == "/healthz" {
		return allow()
	}

	zonesBase := "/api/v1/servers/localhost/zones"

	if path == zonesBase && method == "GET" {
		return allow()
	}

	if strings.HasPrefix(path, zonesBase+"/") {
		zoneID := strings.TrimPrefix(path, zonesBase+"/")
		// Some pdns clients append "/export" etc; we only support the bare
		// zone id form.
		if strings.ContainsRune(zoneID, '/') {
			return deny(403, ReasonEndpointNotAllowed, "endpoint not supported")
		}
		zoneID = normalizeZoneID(zoneID)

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

// normalizeZoneID URL-decodes the path segment, then applies the same
// lowercase + trailing-dot normalization used for record names.
func normalizeZoneID(s string) string {
	if dec, err := url.PathUnescape(s); err == nil {
		s = dec
	}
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
		if !recordAllowed(app, name, recType) {
			return deny(403, ReasonRecordNotAllowed,
				"record not allowed: "+name+" "+recType)
		}
	}
	return allow()
}

func recordAllowed(app *config.App, name, recType string) bool {
	for _, r := range app.AllowedRecords {
		if r.Name == name && r.Type == recType {
			return true
		}
	}
	return false
}
