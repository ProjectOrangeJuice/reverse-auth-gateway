# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

This is a reverse authentication gateway written in Go. It acts as an authentication proxy that sits in front of services (typically used with nginx `auth_request`). The gateway validates client IPs against an authorized list before allowing access to protected resources.

**Core concept**: Services make requests to the `/access` endpoint. The gateway responds with HTTP 200 (authorized) or HTTP 401 (unauthorized) based on whether the client IP is in the authorized list.

## Build and Run

**Build the binary**:
```bash
./build.sh
```
This compiles a static binary for Linux (CGO_ENABLED=0), builds a Docker image, and exports it to `gatewayDocker`.

**Build manually**:
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o gateway
```

**Run locally**:
```bash
GATEWAY_PASSWORD=your_password ./gateway
```

The server listens on port 9090. The binary also accepts `-healthcheck`, which probes
`http://127.0.0.1:$PORT/health` and exits non-zero when unhealthy (used by the
container `HEALTHCHECK`; the scratch image has no shell or curl).

**Go module**: `go.mod` carries `go 1.27.5` and no `require` entries, so `go.sum` is
committed empty (kept for `-mod=readonly` builds). Do **not** add a `toolchain go1.27.5`
line: Go 1.27.5 rejects it as redundant with the `go` directive (`updates to go.mod
needed; to update it: go mod tidy`), and `go 1.27.5` alone already makes
`GOTOOLCHAIN=auto` run the build with go1.27.5 without a system-wide install.

## Environment Variables

- `GATEWAY_PASSWORD` (required): Password for the `/unlock` endpoint. The process refuses to start if this is unset or empty.
- `COOKIE_DOMAIN` (optional): Domain attribute for the session cookie. **Set this to the parent domain (e.g. `harriso.co.uk`) for multi-subdomain deployments** so one unlock covers `bit.`/`home.`/`unlock.` and, crucially, survives client IP changes (mobile, VPN, iCloud Private Relay — which rotate the source IP per connection). Unset = a host-only cookie scoped to the unlock subdomain, which will NOT be sent to the protected services, leaving them dependent on the IP allowlist alone.
- `COOKIE_NAME` (optional): Session cookie name (default: "gateway_session")
- `CLIENT_IP_HEADER` (optional): Header the fronting proxy uses to pass the real client IP (default: "X-Gateway-Client-IP"). Caddy sets it per request from Cloudflare's `CF-Connecting-IP`. The header is only honoured when the connecting peer is in `TRUSTED_PROXIES`; a request that carries it from any other peer is refused with HTTP 403 (fail closed) and the header is never used as an IP. Falls back to the connecting IP if unset/missing/malformed. This is what makes IP whitelisting key on the per-visitor IP rather than a shared Cloudflare PoP.
- `TRUSTED_PROXIES` (optional): Comma-separated list of trusted proxy IPs/CIDRs. Defaults to private ranges (`10/8`, `172.16/12`, `192.168/16`, `127.0.0.1/8`, `::1/128`, `fc00::/7`, `fe80::/10`) plus Tailscale/Railway CGNAT (`100.64.0.0/10`). This is both the `X-Forwarded-For` / `X-Real-IP` fallback list **and** the only peers whose `CLIENT_IP_HEADER` is accepted — the gateway binds `:PORT` on all interfaces (Railway private networking reaches it as `reverse-auth-gateway.railway.internal:8080` from a `fd12::/16` / `10.x` private address), so the peer address is the only thing that separates the fronting Caddy from anyone else. Cloudflare ranges are intentionally excluded — the real client IP arrives via `CLIENT_IP_HEADER`, not by walking X-Forwarded-For across Cloudflare. An empty or fully invalid list trusts nobody: header-bearing requests then get 403.
- `ALLOW_LOCAL_BYPASS` (optional): Set to "true" to allow local IPs (192.168.0-29.x) to bypass authentication
- `IP_EXPIRATION_DAYS` (optional): Number of days before an authorized IP expires (default: 30)
- `MAX_LOGIN_FAILURES` (optional): Failed unlock attempts from one IP before it is locked out (default: 5)
- `LOCKOUT_MINUTES` (optional): How long a locked-out IP stays locked, returning HTTP 429 (default: 15)
- `PERSIST_FILE` (optional): Path to file for persisting authorized IPs (default: "granted_ips.json"; the container image sets `/data/granted_ips.json`, the only writable path for the non-root user)
- `SLACK_WEBHOOK_URL` (optional): Slack Incoming Webhook URL. If set, notifications are sent for both successful unlocks ("203.0.113.42 unlocked") and incorrect password ("203.0.113.42 incorrect password"). Delivery goes through a single worker with a bounded queue: a burst of failed unlocks is coalesced into one message per IP (suffixes `(xN)` / `(+N suppressed)`), at most one message per IP+outcome per 5 minutes, and nothing is sent for an IP that is already locked out.

## Architecture

### Main Entry Point
[gateway.go](gateway.go) - Sets up a stdlib `net/http` `ServeMux`, configures the built-in per-IP token-bucket rate limiter ([ratelimit.go](ratelimit.go)), and defines routes:
- `GET /health` - Liveness probe (no auth, no rate limit)
- `POST /unlock` - Password authentication with rate limiting (2 req/sec, burst 5, keyed on real client IP)
- `GET /unlock` - Unlock page (same rate limit as POST)
- `GET /access` - Authorization check endpoint (called by nginx/Caddy auth_request)
- `/css/*` - Static CSS files

### Web Package Structure
All HTTP handlers and core logic are in the [web/](web/) package:

**[web/web.go](web/web.go)** - Core types and initialization:
- `Handlers` struct holds templates, password, authorized IPs (`granted` map keyed by IP), and persistence config
- `authed` struct tracks the minimum auth state: IP, auth time, and session token
- Input validation functions check passwords for null bytes, valid UTF-8, and length limits
- `SetupHandlers()` loads HTML templates, restores persisted IPs, and starts expiration cleanup
- `loadGranted()` restores authorized IPs from JSON file on startup, skipping expired entries and deduping multiple records for the same IP
- `saveGranted()` persists current authorized IPs to JSON file (called after each new auth)
- `cleanupExpiredIPs()` background goroutine that removes expired IPs every hour
- `isExpired()` checks if an IP authorization has exceeded the expiration duration

**[web/unlock.go](web/unlock.go)** - Authentication flow:
- Validates password input against security criteria
- On correct password: adds or refreshes the IP in `granted`, reusing the existing session cookie for that IP, and persists to file
- On wrong password: logs the failed login IP without storing attempted passwords
- `addGranted()` stores `AuthedTime` as `time.Time` for expiration tracking and preserves one active session per IP
- Both `UnlockPage` and `AccessPage` refuse a request that carries `CLIENT_IP_HEADER` from a peer outside `TRUSTED_PROXIES` (HTTP 403, see `rejectUntrustedClientIPHeader`)

**[web/notify.go](web/notify.go)** - Slack notifications:
- `notify(ip, unlocked)` only enqueues (non-blocking, drops when the 64-entry queue is full); no goroutine or HTTP POST per failed unlock
- `notifyLoop` is the single worker: it folds everything already queued into one pass, sends at most one POST per IP + outcome per `notifyCoalesceWindow` (5 minutes), and reports suppressed counts on the next message
- Coalescing tables are capped (`notifyMaxKeys`) so they cannot grow unbounded under an IP flood

**[web/access.go](web/access.go)** - Authorization logic:
- Checks if client IP is in `granted` slice and verifies it hasn't expired
- Returns HTTP 401 if IP is found but has exceeded expiration duration
- Falls back to local IP bypass if `ALLOW_LOCAL_BYPASS=true` and the parsed IPv4 address is in 192.168.0.0–192.168.29.255

### Concurrency Patterns
- `grantedLock` (mutex) protects the `granted` map
- Each `authed` record has `recordEditLock` (mutex) protecting its auth timestamp and session token

### Security Features
- Real client IP comes from `CLIENT_IP_HEADER` (Caddy → CF-Connecting-IP), so grants/checks key on the per-visitor IP, not a shared Cloudflare PoP (see `ClientIP()` in [web/access.go](web/access.go))
- `CLIENT_IP_HEADER` is only trusted from a `TRUSTED_PROXIES` peer; from any other peer the header is ignored and the request is refused with HTTP 403, so an exposed or misconfigured gateway fails closed instead of letting a caller spoof someone else's granted IP
- Per-IP rate-limit buckets and lockout entries are capped at 1024 keys (`defaultMaxRateLimitKeys`, `maxLoginAttemptKeys`) and fail closed for new keys once full (stale entries are swept first), with limiters swept at least every minute — this keeps them inside `GOMEMLIMIT=15MiB` under an IP flood; a full lockout table refuses new IPs' unlock attempts with HTTP 429
- Per-IP lockout after `MAX_LOGIN_FAILURES` failed unlocks: returns HTTP 429 with `Retry-After` for `LOCKOUT_MINUTES` (see [web/lockout.go](web/lockout.go)). This is the primary brute-force defense on the cloud path, where fail2ban can't see the gateway logs.
- Failed unlock POSTs return HTTP 401 (distinguishable in access logs); the page still renders for the user
- Rate limiting on /unlock (2 req/sec, burst 5)
- Input validation for passwords (null bytes, UTF-8, length limits)
- Failed login attempts are logged without storing attempted password values
- Persist file is written atomically (temp file + rename, serialized behind `saveLock`) so a crash mid-write can't truncate it and drop every grant
- ReadHeaderTimeout of 3 seconds on HTTP server
- Local IP bypass requires explicit opt-in via environment variable

## Testing Strategy
Tests cover:
- Session-cookie setting and rejection behavior in [web/access_test.go](web/access_test.go)
- Reusing the same session for repeat grants from one IP
- Startup dedupe of persisted records for the same IP
- Accepting trusted proxy IP and CIDR values and `X-Forwarded-For` / `X-Real-IP` fallback in [web/access_test.go](web/access_test.go)
- Rate limiting burst, refill, TTL pruning, `maxKeys` fail-closed behaviour, recovery middleware, and static CSS directory blocking in [gateway_test.go](gateway_test.go)
- `-healthcheck` probing (200 vs non-200 vs nothing listening) in [gateway_test.go](gateway_test.go)
- Rejecting `CLIENT_IP_HEADER` from untrusted peers and ignoring it for IP resolution in [web/access_test.go](web/access_test.go) and [web/unlock_test.go](web/unlock_test.go)
- Lockout table cap failing closed (both `registerFailedLogin` and the `/unlock` 429) in [web/unlock_test.go](web/unlock_test.go)
- Slack notification coalescing, suppressed-count reporting, bounded queue, and no notification once locked out in [web/notify_test.go](web/notify_test.go)

## Docker Deployment
The [Dockerfile](Dockerfile) is a multi-stage build: a `golang:1.27.5-alpine` builder (pinned by
digest) copies `go.mod` + `go.sum`, runs `go mod download && go mod verify`, builds with
`-mod=readonly`, and the runtime stage is `FROM scratch` (minimal attack surface) with:
- `/gateway` binary, `web/src/` (HTML templates and CSS), CA certificates
- `/data` owned by UID/GID `65532`, writable by the process; `PERSIST_FILE=/data/granted_ips.json`
- `USER 65532:65532` (numeric: scratch has no `/etc/passwd`) — the process runs non-root
- `HEALTHCHECK` running `/gateway -healthcheck` (no shell or curl in the image)

Deploy the saved image with:
```bash
docker load < gatewayDocker
```
