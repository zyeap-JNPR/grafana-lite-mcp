# Security

`grafana-lite-mcp` is strictly read-only and supports local cookie-based SSO authentication as well
as Grafana Service Account tokens (`GRAFANA_TOKEN`). Local browser storage state (`0600`) and
persistent browser profiles (`0700`) can act as you while their sessions remain valid. Keep them
private, outside repositories, and out of screenshots, issue reports, logs, and backups shared with
others.

The server makes no network request during startup, initialization, or tool listing. Per-tool requests use strict bounded timeouts. A 401 retries at most once, and only after reloading materially changed local storage state; CSRF failures never retry.

HTTP requests target the configured Grafana URL. Browser automation is restricted to its exact
origin (scheme, hostname, and port); interactive sign-in additionally permits configured or
auto-discovered HTTPS identity-provider hosts on port 443. Browser automation uses isolated
Playwright contexts (`launch` or an isolated `0700` `GRAFANA_BROWSER_PROFILE_DIR`) and never
accesses your personal system browser profile.

Responses and logs redact credential-shaped fields recursively. The raw API tool is GET-only, restricted to normalized `/api/` paths, and blocks sensitive administrative and identity endpoints.

## Boundaries

- All platform, Prometheus, Loki, Tempo, and datasource reads are strictly non-mutating. Only the
  following read-only POST routes are ever used:
  - `POST /api/ds/query` (in `grafana_run_panel_query` and `grafana_query_datasource`)
  - datasource-configured PromQL `POST /api/v1/query`, `/api/v1/query_range`, `/api/v1/series`, and
    `/api/v1/labels`
  - Tempo `POST /api/v2/traces/diff`
  No tool creates, updates, or deletes Grafana resources.
- `grafana_query_datasource` and `grafana_run_panel_query` (after template-variable substitution)
  enforce `_validate_readonly_ds_queries`: it requires 1–20 JSON query objects, tokenizes SQL
  outside comments and string/identifier literals to allow only single read-only statements
  (`SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `DESC`, `EXPLAIN` without `ANALYZE`, `VALUES`, `TABLE`)
  without mutating clauses, `INTO`, row locks, `#`, executable `/*!` comments, nested block
  comments, or backslash-escaped quotes on SQL datasources or explicit SQL fields
  (`rawSql`/`rawSQL`/`sql`), and recursively blocks non-`GET` HTTP `method` keys (case-insensitive)
  and GraphQL queries. This guard is defense-in-depth; configure read-only database credentials on
  the Grafana datasource as the authoritative enforcement boundary.
- HTTP/SSE transports default to binding on loopback (`127.0.0.1`). Binding to a non-loopback host
  emits a warning because HTTP transports have no built-in authentication layer.
- `X-Grafana-Org-Id` headers are validated by `normalize_org_id` to accept only positive integers
  (rejecting booleans, zero, negative, and non-numeric values).
- Server-side `/render/` screenshot responses are accepted only when `Content-Type` contains
  `image/png` and the body starts with the PNG magic header (`\x89PNG\r\n\x1a\n`).
- `GRAFANA_URL` must not include credentials, a query, or a fragment. Browser navigation stays on
  its exact origin; interactive login additionally permits explicit or `/login`-redirect-discovered
  HTTPS IdP entries on port 443.
- `GRAFANA_URL` may include a Grafana path prefix. Sign-in and browser tools preserve that prefix.
- Storage state reloads when its mtime changes; the file must be a regular, non-symlink, mode
  `0600` file. Rotated cookies returned by configured Grafana host are atomically retained; only
  cookies matching configured host/path/scheme/expiry are used. Local status reports cookie expiry,
  not server-side usability, unless explicitly live-verified.
- When `GRAFANA_TOKEN` (or `GRAFANA_SERVICE_ACCOUNT_TOKEN`) is set, API requests authenticate via
  `Authorization: Bearer` without reading or writing cookie state; token values are never included
  in `auth status` or tool outputs.
- `GRAFANA_AUTO_REFRESH=1` (default in `serve`) only triggers single-flight, headless-first SSO
  refresh on missing/expired authentication or `401`/login redirect; timeouts, 403/CSRF, invalid
  JSON, and unsafe/invalid state never trigger sign-in. SSO/MFA still requires the user. `serve`
  never launches a browser at startup.
- Login and cookie rotation writers coordinate with private, credential-free process lock
  files alongside state. Late rotations cannot replace a newer saved session token; state
  replacement remains atomic and tools reload by mtime. Locks are advisory, Unix-only, and
  do not coordinate unrelated software or browser tabs.
- Every HTTP request has a total timeout (default 10s, max 30s). A 401/login redirect may retry
  once only after a materially changed local storage state is reloaded; 403/CSRF responses never
  retry.
- `grafana_raw_api` accepts normalized GET-only `/api/` paths and denies sensitive admin, identity,
  provisioning, contact-point, and alertmanager routes. User-supplied path segments (UIDs, label
  names, query IDs) are validated against strict allowlists before use.
- Responses recursively redact cookies, authorization material, CSRF values, secrets, passwords,
  API/integration/routing/private keys, webhook URL credentials, and `secureJsonData`; contact-point
  settings are never returned.
- Screenshot paths reject traversal and symlink targets (including dangling symlinks), enforce
  `0700` directory / `0600` file permissions, and write server-rendered PNGs with `O_NOFOLLOW`.
  Browser contexts are isolated — no generic evaluate/click/navigate tool exists.

If Grafana reports a CSRF block, confirm `GRAFANA_URL` exactly matches the browser origin
(scheme, host, port), sign in again, then retry.
