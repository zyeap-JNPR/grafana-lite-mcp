# grafana-lite-mcp

Fast, read-only Grafana MCP server and direct CLI for AI agents and scripts. Supports both
cookie-based SSO authentication (Okta, Entra ID, Duo, OneLogin, Google, etc.) and Grafana Service
Account tokens (`GRAFANA_TOKEN`).

`serve` starts offline without network I/O or credential checks, so tool discovery always succeeds
even before signing in.

Use it as a full or filtered MCP server (`serve`), or invoke tools directly from the CLI (`tools`,
`call`, `query`) with zero upfront MCP schema overhead and scriptable JSON output.

## Quickstart

Install directly with `uv` (Python 3.13+):

```bash
uv tool install git+https://github.com/zyeap-JNPR/grafana-lite-mcp
grafana-lite-mcp init --url https://grafana.example.com
```

Or from a local checkout:

```bash
uv sync --all-groups
uv tool install .
grafana-lite-mcp init --url https://grafana.example.com
```

`init` performs end-to-end setup:
1. Auto-discovers SSO identity-provider redirect hosts from `GRAFANA_URL/login` (skipped when
   `GRAFANA_TOKEN` or `GRAFANA_SERVICE_ACCOUNT_TOKEN` is set).
2. Writes `~/.config/grafana-lite-mcp/.env` (`0600`) with `GRAFANA_URL` (plus `GRAFANA_IDP_HOSTS`,
   a `0700` persistent browser profile path, in-process keepalive, and auto-refresh for cookie
   SSO).
3. Verifies `/api/user` — opening an isolated sign-in browser for SSO (auto-installing matching
   Playwright Chromium on first use if needed) or verifying `GRAFANA_TOKEN` directly without a
   browser. Pass `--no-login` to skip verification.
4. Prints a ready-to-paste `mcpServers` JSON snippet for your MCP client.

> **Multiple Grafana instances**: Pass `--name` to register additional environments side by side
> (for example `grafana-lite-mcp init --name grafana-staging --url https://staging.grafana.example.com`),
> which isolates `.env`, cookie state, and browser profile per instance.

> **Agent Skill (Optional, Zero MCP Overhead)**: Install the bundled CLI skill for coding agents
> (`skills/grafana-lite/SKILL.md`):
> ```bash
> npx skills add zyeap-JNPR/grafana-lite-mcp -g
> ```

See [First-time setup](docs/setup.md) for manual configuration, Service Account token auth
(`GRAFANA_TOKEN`), and multi-instance setups.

## Updating

If installed from GitHub with `uv tool`:

```bash
uv tool upgrade grafana-lite-mcp
```

Or from a local checkout:

```bash
git pull
uv tool install --force .
```

Your `~/.config/grafana-lite-mcp/` config, cookie state, and browser profile are preserved across
upgrades. Restart your MCP client to pick up the updated binary.

## Authentication & Session Lifecycle

The CLI loads configuration from `--env-file` / `GRAFANA_ENV_FILE`, a `.env` file found from the
working directory upward, or `~/.config/grafana-lite-mcp/.env`.

```bash
grafana-lite-mcp auth login [--persistent-profile]    # interactive browser sign-in
grafana-lite-mcp auth refresh [--persistent-profile]  # re-authenticate expired session
grafana-lite-mcp auth status [--verify]               # local or live-verified status
grafana-lite-mcp auth logout [--all]                  # delete local session state (+ profile with --all)
```

- **Auto-discovered IdP hosts**: If `GRAFANA_IDP_HOSTS` is unset, `auth login` and `init`
  automatically inspect HTTPS `/login` redirects and allow companion domains (`okta.com`,
  `oktacdn.com`, `duosecurity.com`, `microsoftonline.com`, `msauth.net`).
- **Fast SSO refresh (`--persistent-profile` / `GRAFANA_BROWSER_PROFILE_DIR`)**: Keeps SSO IdP
  cookies in `~/.config/grafana-lite-mcp/browser-profile` (`0700`) so subsequent `auth refresh`
  runs complete in ~1s without re-prompting MFA, while `storage-state.json` (`0600`) stores only
  host-scoped Grafana cookies.
- **Service Account tokens (`GRAFANA_TOKEN`)**: Set `GRAFANA_TOKEN` (or
  `GRAFANA_SERVICE_ACCOUNT_TOKEN`) in `.env` for zero-browser `Authorization: Bearer` authentication
  across API, screenshot, and page-inspection tools.

### Keeping cookie sessions alive

Grafana rotates session cookies roughly every 10 minutes and expires inactive sessions after 7 days:
- **During active MCP sessions**: `serve` automatically persists rotated cookies on every tool call
  and runs a lightweight in-process keepalive every 5 minutes after the first request.
- **On expiry or `401`**: `serve` defaults to `GRAFANA_AUTO_REFRESH=1`, triggering a single-flight,
  headless-first SSO refresh and retrying the request once (opening a browser window only if
  interactive MFA is required).

## MCP Client Configuration

Add `grafana-lite` to your MCP client's server configuration file using the standard stdio
`mcpServers` format:

```json
{
  "mcpServers": {
    "grafana-lite": {
      "command": "grafana-lite-mcp",
      "args": ["serve"]
    }
  }
}
```

Or to run directly from a repository checkout via `uv`:

```json
{
  "mcpServers": {
    "grafana-lite": {
      "type": "stdio",
      "command": "uv",
      "args": ["--directory", "/absolute/path/to/grafana-lite-mcp", "run", "grafana-lite-mcp", "serve"],
      "env": {
        "GRAFANA_URL": "https://grafana.example.com/",
        "GRAFANA_STORAGE_STATE_PATH": "~/.config/grafana-lite-mcp/storage-state.json",
        "GRAFANA_LOG_LEVEL": "INFO"
      }
    }
  }
}
```

For named multi-instance setups, pass `["--env-file", "~/.config/grafana-lite-mcp/<name>.env", "serve"]`
in `args`.

### Slim toolset filtering & transports

Reduce MCP schema overhead by passing an allowlist or denylist of tool names or `TOOL_CATEGORIES`
(repeatable, comma-separated):

```bash
grafana-lite-mcp serve --enabled-tools core,dashboards,prometheus
grafana-lite-mcp serve --disable-tools browser,raw
```

The same filtering can be configured via `GRAFANA_ENABLED_TOOLS` and `GRAFANA_DISABLED_TOOLS` in
your environment or `.env` file.

`serve` supports three MCP transports:

```bash
grafana-lite-mcp serve --transport stdio                                     # default
grafana-lite-mcp serve --transport streamable-http --host 127.0.0.1 --port 8000
grafana-lite-mcp serve --transport sse --host 127.0.0.1 --port 8000
```

> **Security**: Keep HTTP/SSE transports bound to loopback (`127.0.0.1`, `localhost`, or `::1`).
> Binding to a non-loopback host logs a warning because it exposes local Grafana credentials without
> transport-level authentication.

## Direct CLI Mode (Zero MCP Overhead)

Invoke the same read-only tools directly from a shell or agent skill
([`skills/grafana-lite/SKILL.md`](skills/grafana-lite/SKILL.md)) for scriptable JSON output
without loading all MCP tool schemas into context:

```bash
# Discover tools and categories offline (--json includes full parameter schemas)
grafana-lite-mcp tools --category prometheus
grafana-lite-mcp tools --json --pretty

# Invoke any tool directly
grafana-lite-mcp call grafana_search_dashboards --arg query=api --pretty
grafana-lite-mcp call grafana_alerting --args '{"mode":"notification_groups"}'

# Shortcuts for common queries
grafana-lite-mcp query prom 'up' --mode compact --pretty
grafana-lite-mcp query loki '{app="api"} |= "error"' --start now-15m --limit 100
grafana-lite-mcp query tempo --mode exceptions --limit 20 --format auto
grafana-lite-mcp query tempo --mode diff --trace-id <idA> --compare-trace-id <idB>
grafana-lite-mcp query panel <dashboard-uid> --panel-id 1 --var env=prod --start now-1h
grafana-lite-mcp query ds <datasource-uid> --mode schema
grafana-lite-mcp query ds <datasource-uid> --queries '[{"refId":"A","rawSql":"SELECT 1"}]' --org-id 1
```

`query prom`, `query loki`, `query tempo`, `query panel`, and `query ds` also support `--pretty`
and datasource/time-window flags (`--uid`, `--name`, `--start`, `--end`, `--step`, `--mode`).
`call` accepts both `--args '<json-object>'` and repeatable `--arg key=value` overrides.

## Tools (20 default, 19 with `--disable-tempo`)

When `datasource_uid` and `datasource_name` are omitted on Prometheus, Loki, or Tempo tools, the
server automatically selects the marked default (`isDefault`) or sole matching datasource of that
type.

Tools are grouped into 10 `TOOL_CATEGORIES` for filtering via `--enabled-tools` /
`--disable-tools` (or `GRAFANA_ENABLED_TOOLS` / `GRAFANA_DISABLED_TOOLS`): `core`, `dashboards`,
`prometheus`, `loki`, `tempo`, `alerting`, `annotations`, `browser`, `datasource`, and `raw`.

| Category | Tool | Modes / purpose |
|---|---|---|
| `core` | `grafana_health` | Grafana health with elapsed milliseconds |
| `core` | `grafana_current_user` | Non-sensitive current-user fields (`email`, `org_id`, optional `include_orgs=true`) |
| `core` | `grafana_auth_status` | Local status; live `verify=true` check and automatic `refresh_if_expired=true` recovery |
| `core` | `grafana_list_datasources` | Redacted datasource discovery (`uid`, substring `name`/`type`, `org_id`, optional `check_health=true`) |
| `core` | `grafana_build_link` | Local `dashboard`, `panel`, `explore` (`left` + Grafana 10.2+ `panes_url`) link creation |
| `dashboards` | `grafana_search_dashboards` | Dashboard/folder search (`type`: `dash-db` / `dash-folder`) with `folder_path`, `starred` filter, and pagination |
| `dashboards` | `grafana_get_dashboard` | `summary` (panels + variables), compact recursive `panels` (v1 & v2 schemas), `versions`, bounded `property`, opt-in `raw` |
| `dashboards` | `grafana_run_panel_query` | Resolve dashboard variables/macros (`$__rate_interval`, `$__interval`, `$__range`) and execute panel queries (including `__expr__` expressions) with per-target error isolation |
| `dashboards` | `grafana_folders` | `list`, `get` |
| `prometheus` | `grafana_query_prometheus` | PromQL instant/range, named query plans, comparisons, reductions, histogram/quantiles (e.g. `0.95` / `95%`), top-k — see [docs/querying.md](docs/querying.md) |
| `prometheus` | `grafana_prometheus_metadata` | `metric_names`, `label_names`, `label_values`, `metric_metadata`, `series` |
| `loki` | `grafana_query_loki` | Bounded LogQL range/instant read and batches (streams + metric `matrix`/`vector`) — see [docs/querying.md](docs/querying.md) |
| `loki` | `grafana_loki_metadata` | `label_names` (`labels`), `label_values` (`values`), `series`, `stats`, `patterns` |
| `tempo` | `grafana_query_tempo` | Enabled by default (`--disable-tempo` to hide): `trace`, `search`, `exceptions`, `diff` (`trace_id`+`compare_trace_id`), `metrics`, `services`, `attribute_names` (`tag_names`/`tags`), `attribute_values` (`tag_values`), LLM-optimized `format="auto"` (or `"json"`) |
| `alerting` | `grafana_alerting` | `rules` (runtime state, `datasource_uid`, `rule_group`, `label_selectors` supporting `=`, `!=`, `=~`, `!~`), `rule`, `versions`, `contact_points`, `policies`, `mute_timings`, `silences`, `instances`, `notification_groups` |
| `annotations` | `grafana_annotations` | `list` (annotation reads) and `tags` (annotation tag discovery) |
| `browser` | `grafana_dashboard_screenshot` | Server-side PNG rendering via `/render/` (`prefer_server_render=True`, optional `org_id`) with automatic fallback to isolated Playwright Chromium |
| `browser` | `grafana_browser_page_info` | Sanitized same-origin page info with bounded links |
| `datasource` | `grafana_query_datasource` | Generic read-only `/api/ds/query` execution (SQL `SELECT`/`WITH` only; mutating verbs blocked; `GET`-only Infinity; `org_id`) and `schema` hints mode |
| `raw` | `grafana_raw_api` | Guarded GET-only `/api/` endpoint (optional `org_id`) |

See [docs/querying.md](docs/querying.md) for Prometheus, Loki, and Tempo request/response shapes,
date-math syntax, result modes (`compare`, `histogram`, `topk_series`, etc.), and worked examples.

## Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `GRAFANA_URL` | *(required)* | Base HTTP(S) origin (optional path prefix; no credentials, query, or fragment) |
| `GRAFANA_STORAGE_STATE_PATH` | `~/.config/grafana-lite-mcp/storage-state.json` | Host-scoped Grafana cookie file (`0600`) |
| `GRAFANA_BROWSER_PROFILE_DIR` | *(unset; set by `init`)* | Persistent Playwright profile directory (`0700`) for fast SSO refresh |
| `GRAFANA_IDP_HOSTS` | *(auto-discovered)* | Comma-separated HTTPS SSO hostnames allowed during interactive sign-in |
| `GRAFANA_KEEPALIVE_INTERVAL_SECONDS` | `300` in `serve` (`0` otherwise) | Background `/api/user` keepalive interval during active MCP sessions |
| `GRAFANA_AUTO_REFRESH` | `1` in `serve` (`0` otherwise) | Automatically trigger single-flight headless-first SSO refresh on `401` or expired cookies |
| `GRAFANA_TOKEN` | *(unset)* | Optional Grafana Service Account Bearer token (`GRAFANA_SERVICE_ACCOUNT_TOKEN` alias) |
| `GRAFANA_SESSION` | *(unset)* | Optional explicit session cookie override |
| `GRAFANA_SESSION_COOKIE_NAME` | `grafana_session` | Session cookie name when using `GRAFANA_SESSION` |
| `GRAFANA_EXTRA_COOKIES` | *(unset)* | Optional `name=value; name2=value2` or JSON object extra cookies |
| `GRAFANA_ORG_ID` | *(unset)* | Optional `X-Grafana-Org-Id` header value (overridable per call via `org_id` on supported tools) |
| `GRAFANA_ENABLED_TOOLS` | *(unset — all enabled)* | Comma-separated allowlist of tool names or `TOOL_CATEGORIES` for `serve` and `tools` |
| `GRAFANA_DISABLED_TOOLS` | *(unset)* | Comma-separated denylist of tool names or `TOOL_CATEGORIES` for `serve` and `tools` |
| `GRAFANA_MAX_RESPONSE_CHARS` | `250000` | Maximum serialized JSON response size in characters (minimum `10000`) |
| `GRAFANA_SCREENSHOT_DIR` | `~/grafana-lite-mcp-screenshots` | Output directory (`0700`) for dashboard/panel screenshots |
| `GRAFANA_MAX_LOOKBACK_DAYS` | `7` | Maximum query lookback window in days (`1`–`365`) |
| `GRAFANA_HTTP_TIMEOUT_SECONDS` | `10` | Per-request HTTP timeout in seconds (`>0` and `<=30`) |
| `GRAFANA_LOG_LEVEL` | `INFO` | Python log level written to `stderr` |

## Security

See [SECURITY.md](SECURITY.md) for security boundaries, redaction guarantees, and file permission invariants.

## Troubleshooting

| Symptom | Action |
|---|---|
| 302, 401, HTML response, or `AUTH_EXPIRED` | Run `grafana-lite-mcp auth refresh` (or call `grafana_auth_status(refresh_if_expired=true)`) |
| Session expires while idle | `GRAFANA_AUTO_REFRESH=1` (default in `serve`) refreshes on next call; otherwise run `grafana-lite-mcp auth refresh` |
| 403 / `CSRF_BLOCKED` | Ensure `GRAFANA_URL` exactly matches the Grafana origin, then run `auth refresh` |
| `FORBIDDEN` | Verify your Grafana user or Service Account has Viewer permissions for the target resource |
| DNS, TLS, or `UPSTREAM_ERROR` | Verify network/VPN connectivity and TLS certificates |
| `TIMEOUT` | Narrow time range or label selectors; increase `GRAFANA_HTTP_TIMEOUT_SECONDS` (up to `30`) |
| `BROWSER_ERROR` | Run `uvx --from playwright playwright install chromium` (or `uv run playwright install chromium` from a checkout) |

Run live smoke verification deliberately against an authenticated instance:

```bash
GRAFANA_LITE_ALLOW_LIVE_SMOKE=1 scripts/smoke_test.sh
```
