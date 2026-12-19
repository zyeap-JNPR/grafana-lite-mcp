# First-time setup

## Install

Install directly with `uv` (Python 3.13+):

```bash
uv tool install git+https://github.com/zyeap-JNPR/grafana-lite-mcp
```

Or from a repository checkout:

```bash
uv sync --all-groups
uv tool install .
```

Playwright Chromium is installed automatically on first browser launch (interactive SSO login, page
inspection, or fallback screenshots when Grafana's server-side `/render/` endpoint is unavailable).
`serve` and Service Account token auth (`GRAFANA_TOKEN`) do not require a browser. If automatic
download fails behind a proxy, install manually with `uvx --from playwright playwright install chromium`
(or `uv run playwright install chromium` from a checkout).

## One-command setup (`init`)

After installing the CLI:

```bash
grafana-lite-mcp init --url https://grafana.example.com/
```

`grafana-lite-mcp init` automates the initial configuration:
1. Auto-discovers SSO identity-provider hosts from `https://grafana.example.com/login` redirects
   (and expands companion domains such as `oktacdn.com`, `duosecurity.com`, `msauth.net`). Skipped
   automatically when `GRAFANA_TOKEN` or `GRAFANA_SERVICE_ACCOUNT_TOKEN` is set.
2. Writes `~/.config/grafana-lite-mcp/.env` (`0600`) with `GRAFANA_URL` (plus `GRAFANA_IDP_HOSTS`,
   `GRAFANA_BROWSER_PROFILE_DIR=~/.config/grafana-lite-mcp/browser-profile`,
   `GRAFANA_KEEPALIVE_INTERVAL_SECONDS=300`, and `GRAFANA_AUTO_REFRESH=1` for cookie SSO).
3. Verifies `/api/user` — opening the sign-in browser for SSO (auto-installing Chromium if needed)
   or verifying your Service Account token directly without launching a browser.
4. Prints a ready-to-paste `mcpServers` JSON snippet for your MCP client.

### Service Account token setup (`GRAFANA_TOKEN`)

For headless or non-expiring Service Account authentication, write `GRAFANA_TOKEN` to
`~/.config/grafana-lite-mcp/.env` (`0600`) and run `init` to save `GRAFANA_URL` and verify
`/api/user` with zero browser install:

```bash
mkdir -p ~/.config/grafana-lite-mcp && chmod 700 ~/.config/grafana-lite-mcp
umask 077 && printf 'GRAFANA_TOKEN=your-service-account-token\n' > ~/.config/grafana-lite-mcp/.env
grafana-lite-mcp init --url https://grafana.example.com/
```

### Multiple Grafana environments

To register multiple Grafana instances side by side (for example production and staging), pass
`--name`:

```bash
grafana-lite-mcp init --name grafana-prod --url https://grafana.example.com/
grafana-lite-mcp init --name grafana-staging --url https://staging.grafana.example.com/
```

Each named instance writes `~/.config/grafana-lite-mcp/<name>.env`, isolates cookie state and
browser profile paths, and prints the exact `--env-file` `mcpServers` JSON snippet to copy into
your MCP client configuration.

### Optional: Install the Agent Skill (Zero MCP Overhead)

To let coding agents query Grafana directly via the CLI without loading MCP tool schemas into
context, install the bundled skill from `skills/grafana-lite/SKILL.md`:

```bash
npx skills add zyeap-JNPR/grafana-lite-mcp -g
```

## Manual configuration and sign in

Set `GRAFANA_URL` (and optionally `GRAFANA_IDP_HOSTS`, `GRAFANA_BROWSER_PROFILE_DIR`, or
`GRAFANA_TOKEN`) in `~/.config/grafana-lite-mcp/.env` or a `.env` file found from the working
directory. Example values:

```dotenv
GRAFANA_URL=https://grafana.example.com/
GRAFANA_IDP_HOSTS=login.example.com
GRAFANA_BROWSER_PROFILE_DIR=~/.config/grafana-lite-mcp/browser-profile
GRAFANA_KEEPALIVE_INTERVAL_SECONDS=300
GRAFANA_AUTO_REFRESH=1
```

For headless or non-expiring Service Account authentication, set `GRAFANA_TOKEN` (or
`GRAFANA_SERVICE_ACCOUNT_TOKEN`) in `~/.config/grafana-lite-mcp/.env`; when set, API requests use
`Authorization: Bearer <token>` and no browser login is required.

Keep the config file private (`0600`). Never put passwords, session cookies, or storage-state data
in it or in MCP client configuration. The default cookie file is
`~/.config/grafana-lite-mcp/storage-state.json`.

Sign in and verify the session:

```bash
grafana-lite-mcp auth login
grafana-lite-mcp auth status --verify
```

Login opens an isolated browser. Complete SSO/MFA there; do not send credentials to the assistant.

## Connect your MCP client

Manually add the stdio entry shown in [README.md](../README.md#mcp-client-configuration) to your
MCP client configuration. Preserve other MCP server entries. Set `GRAFANA_URL` in the entry or rely
on the local dotenv file. Restart your MCP client, then verify that Grafana tools appear (20 by
default, or 19 with `--disable-tempo`).

### Optional: Slim toolset, HTTP/SSE transports, and direct CLI

- **Filter tools to reduce context overhead**: Pass `--enabled-tools` / `--disable-tools` (or set
  `GRAFANA_ENABLED_TOOLS` / `GRAFANA_DISABLED_TOOLS`) with comma-separated tool names or
  `TOOL_CATEGORIES` (`core`, `dashboards`, `prometheus`, `loki`, `tempo`, `alerting`,
  `annotations`, `browser`, `datasource`, `raw`).
- **Choose a transport**: `serve` defaults to `--transport stdio`. For local HTTP clients, pass
  `--transport streamable-http` or `--transport sse` with `--host 127.0.0.1` (default) and
  `--port 8000` (default). Keep HTTP/SSE transports bound to loopback (`127.0.0.1`, `localhost`,
  or `::1`); non-loopback binds log a warning because they expose local Grafana credentials without
  authentication.
- **Direct CLI mode**: Run `grafana-lite-mcp tools`, `grafana-lite-mcp call <tool>`, or
  `grafana-lite-mcp query prom|loki|tempo|panel|ds` directly for scriptable JSON output with zero
  MCP schema overhead.
- **Response size limit**: Set `GRAFANA_MAX_RESPONSE_CHARS` (default `250000`, minimum `10000`) to
  tune truncation for large JSON tool outputs.

If authentication later expires, `serve` automatically attempts a single-flight, headless-first SSO
refresh when `GRAFANA_AUTO_REFRESH=1` (the default in `serve`), falling back to an interactive
browser window only if MFA is required. You can also rerun `grafana-lite-mcp auth refresh` manually.
When `GRAFANA_BROWSER_PROFILE_DIR` is configured (the `init` default), SSO IdP cookies are retained
in that dedicated `0700` profile directory for fast re-authentication while `storage-state.json`
(`0600`) stores only host-scoped Grafana cookies; pass `--no-persistent-profile` to `init` for
ephemeral sign-in sessions. Timeouts, 403/CSRF, and invalid/insecure local state never trigger
sign-in. Tools notice the new state mtime and reload without restarting `serve`.
