# pdns-acme-proxy

[![CI](https://github.com/z23/pdns-acme-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/z23/pdns-acme-proxy/actions/workflows/ci.yml)

A tiny HTTP reverse proxy that sits in front of PowerDNS Authoritative's REST API and adds **per-app API key authentication with record-level authorization**. Each app gets its own key, scoped to a specific list of `(name, type)` pairs (typically `_acme-challenge.<host>` TXT records). The proxy validates the request, then swaps the per-app key for PowerDNS's master key before forwarding upstream.

Primary use case: enabling [Caddy](https://caddyserver.com/) with [`caddy-dns/powerdns`](https://github.com/caddy-dns/powerdns), [Traefik](https://traefik.io/traefik/) with lego's PowerDNS provider, and other ACME DNS-01 clients to share an authoritative PowerDNS server without each app holding god-mode credentials.

```
           X-API-Key: app1-key                X-API-Key: <master>
  Caddy ──────────────────────► proxy ──────────────────────► pdns
                                  │
                                  └── enforces (name, type) scope from config
```

## Quickstart

```bash
# Build
make build

# Create a config (start from examples/config.yaml)
sudo install -d -m 0700 /etc/pdns-acme-proxy
sudo install -m 0600 examples/config.yaml /etc/pdns-acme-proxy/config.yaml

# Edit it: set a real master_key and per-app keys. The shipped placeholders are
# intentionally too short, so the proxy refuses to start until you do. Generate
# keys with e.g. `openssl rand -base64 32`.
sudoedit /etc/pdns-acme-proxy/config.yaml

# Run
./bin/pdns-acme-proxy -config /etc/pdns-acme-proxy/config.yaml

# Smoke-test (use the app key you just configured)
curl -H 'X-API-Key: <your-app1-key>' \
     http://127.0.0.1:8081/api/v1/servers/localhost/zones
```

A real ACME flow with Caddy is documented under "Caddy integration" below.

## Config reference

Default path: `/etc/pdns-acme-proxy/config.yaml`. Overridable via `-config`.

```yaml
listen: "127.0.0.1:8081"        # default; loopback recommended

upstream:
  url: "http://127.0.0.1:8082"  # default
  master_key: "..."             # or set $PDNS_MASTER_KEY (env wins)

log_level: "info"               # debug | info | warn | error

apps:
  - name: "app1"
    key: "app1-secret-key-at-least-24-chars"
    allowed_records:
      - name: "_acme-challenge.app1.example.com."
        type: "TXT"
```

### Startup validation

Refuses to start if any of:

- `upstream.url` is empty or not an absolute URL
- master key is empty, or shorter than 24 characters after trimming whitespace (set in config or env)
- `log_level` is not one of debug/info/warn/error
- no apps defined
- any app has an empty name, missing/short (<24 chars) key, a key with leading/trailing whitespace, or empty `allowed_records`
- two apps share a name or a key
- any `allowed_records` entry is missing `name` or `type`

Warns (does not refuse):

- config file mode looser than 0600
- `listen` bound to a non-loopback address

### Master-key precedence

- `PDNS_MASTER_KEY` set (non-empty) → wins over `upstream.master_key` in config
- `PDNS_MASTER_KEY` set but empty → fatal validation error
- `PDNS_MASTER_KEY` unset → falls back to `upstream.master_key`

## Endpoints

Only the subset of the pdns REST API used by the supported ACME DNS clients is exposed:

| Method | Path | Behaviour |
|---|---|---|
| `GET` | `/api` | Authenticated API-version discovery for lego; returns a local response advertising API v1 without contacting upstream pdns |
| `GET` | `/api/v1/servers/localhost/zones` | Allowed for any authenticated key |
| `GET` | `/api/v1/servers/localhost/zones/{zone_id}` | Allowed if at least one of the key's `allowed_records` falls within `{zone_id}`. **The response is filtered to only the key's `allowed_records`** — every other rrset in the zone is stripped before it reaches the client, so a key cannot read another app's records or the zone's other record types. |
| `PATCH` | `/api/v1/servers/localhost/zones/{zone_id}` | Body parsed; every `rrset` must match one of the key's `(name, type)` pairs, else 403 (no partial forward) |
| `PUT` | `/api/v1/servers/localhost/zones/{zone_id}/notify` | Allowed only for an authenticated key when `{zone_id}` is equal to, or a DNS suffix of, at least one `allowed_records` name; forwarded to pdns without a request body |
| `GET` | `/healthz` | 200 OK, no auth, no upstream call |
| anything else | — | 403 |

PATCH bodies above 1 MiB are rejected with 400 `malformed_body`. Bodies on non-PATCH requests, including zone-notify requests, are dropped before forwarding upstream — no supported endpoint other than PATCH carries one.

## Security model

| Layer | Protects against | Does not protect against |
|---|---|---|
| Fronting Caddy on 443 | Plain HTTP over the network | A compromised app on the web-app host (it has its own key) |
| pdns-acme-proxy | An app key being used outside its allowed `(name, type)` scope | Bugs in pdns itself; abuse from a host that already has the master key |
| pdns `webserver-allow-from` | Reaching the API from anywhere other than the same host | Local processes other than the proxy |

The proxy is **not** a TLS terminator, rate limiter, or general pdns multitenancy layer. Endpoints not in the table above are 403'd by design.

### Threat model and known limitations (v1)

- Keys are **plaintext in the config file**, protected by file permissions (0600 recommended). Hashed keys at rest is a v2 item.
- **No rate limiting.** Put one in the fronting Caddy if needed.
- `allowed_records` entries are **exact matches** — no globs or regex.
- The proxy does **not** terminate TLS. Run behind a real reverse proxy for that.
- Zone-notify authorization uses DNS suffix matching: a key may notify the zone whose name equals an allowed record name, plus any non-root ancestor zone whose name is a DNS suffix of it. For example, a record beneath `internal.example.com.` also authorizes notification of `example.com.` if both zones are hosted by the same pdns. The request carries no body, and no other zone actions are exposed.

## Caddy integration

See `examples/Caddyfile.web-app.example` and `examples/Caddyfile.pdns-host.example`. The fronting Caddy on the pdns host bootstraps its own cert either via HTTP-01 (default, requires port 80 publicly reachable) or via localhost DNS-01 directly against pdns with the master key (no loop — same host, same trust boundary as pdns).

## Traefik / lego integration

Traefik's `pdns` DNS challenge provider is implemented by lego. Configure the ACME resolver in Traefik, for example:

```yaml
certificatesResolvers:
  letsencrypt:
    acme:
      email: ops@example.com
      storage: /data/acme.json
      dnsChallenge:
        provider: pdns
```

Give Traefik the corresponding app-scoped key and point lego at the **root** of the fronting HTTPS server:

```env
PDNS_API_URL=https://pdns.example.com/
PDNS_API_KEY=<app-scoped-key>
PDNS_SERVER_NAME=localhost
```

`PDNS_API_URL` must not include `/api` or `/api/v1`; lego appends the API path during version discovery. `PDNS_SERVER_NAME` must be `localhost`, matching the API paths exposed by this proxy. If API discovery is unavailable (for example, while using an older proxy deployment or a fronting proxy that does not yet route bare `/api`), pin the version explicitly:

```env
PDNS_API_VERSION=1
```

This integration supports `Native`, `Master`, and `Slave` PowerDNS zones. lego skips notification for `Native` zones; after updating a `Master` or `Slave` zone it calls `PUT /api/v1/servers/localhost/zones/{zone_id}/notify`. The proxy permits that call only when the zone ID is equal to, or a DNS suffix of, an allowed record name and forwards it without a request body.

PowerDNS documents the notify operation as supported only for `Master` or `Slave` zones with the corresponding primary or secondary service enabled. `Slave` zones also require renotify to be enabled: set `secondary-do-renotify=yes` (`slave-renotify=yes` before PowerDNS 4.5), or set the zone's `SLAVE-RENOTIFY` metadata to `1`.

## Operational notes

- **SIGHUP**: triggers `config.yaml` reload. New rules take effect on the next request without dropping in-flight requests. Listen address and upstream URL **cannot** be changed at runtime — those changes are refused with an error log and require a restart.
- **Graceful shutdown**: `SIGTERM` / `SIGINT` triggers `http.Server.Shutdown` with a 10-second grace period.
- **Log format**: `log/slog` JSON to stdout, one event per request (skipped for `/healthz`). Fields: `time`, `level`, `msg`, `request_id`, `remote_addr`, `method`, `path`, `app`, `status`, `duration_ms`, `deny_reason`. `deny_reason` is populated only when the proxy itself denied the request (`unknown_key`, `record_not_allowed`, `endpoint_not_supported`, `malformed_body`).
- **Request correlation**: `X-Request-Id` is passed through if present, otherwise a UUIDv4 is generated. Echoed back to the client in the response and forwarded upstream.
- **`X-Forwarded-For`**: the first entry is treated as `remote_addr` for logging.
- **Exit codes**: 0 on graceful shutdown; non-zero on config-load failure or listener error.
- **Keys never appear in logs**, not even at debug level.
- **`/healthz` is liveness-only**: it returns 200 without contacting upstream pdns, so it stays 200 even when pdns is down (real requests then 502). Don't gate a load balancer that can't tolerate transient 502s on it.

## Testing

- `make test` — unit + integration tests with the race detector.
- `make lint` — `golangci-lint run`.
- `make acceptance` — end-to-end against a dockerized PowerDNS (covers spec acceptance criteria 2–5).

A real-Caddy DNS-01 smoke test (spec acceptance criterion 1) is a manual procedure: stand up Caddy with `caddy-dns/powerdns`, point it at the fronting Caddy's HTTPS URL, request a cert. Validate that Let's Encrypt issuance succeeds.

## License

MIT — see `LICENSE`.
