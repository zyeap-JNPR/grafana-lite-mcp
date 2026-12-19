# Copilot instructions for grafana-lite-mcp

Fast, read-only Grafana MCP server supporting cookie-based SSO and Service Account tokens
(`GRAFANA_TOKEN`). Python 3.13+, managed with `uv`.

## Setup

```bash
uv sync --all-groups
uv tool install .
```

`uv sync --all-groups` installs runtime and dev dependencies (`mypy`, `pytest`, `pytest-asyncio`,
`respx`, `ruff`). Playwright Chromium auto-installs on first browser launch (required only for
`auth login`/`auth refresh` and live-render/screenshot fallback); it is not required to run lint,
type-check, the unit test suite, or Service Account token auth.

## User-requested setup

When the user asks “Set up the grafana-lite-mcp server for me” (or equivalent), follow
[`docs/setup.md`](../docs/setup.md) end to end:

- Check for `uv`, Python 3.13+, and existing configuration without printing `.env`, cookies, or
  other sensitive values. Preserve existing config and storage state.
- Run the documented CLI installation step (`uv tool install .` or `uv tool install git+...`).
- Prefer `grafana-lite-mcp init --url <GRAFANA_URL>` for one-step setup
  (auto-discovers SSO IdP hosts, writes `0600` `~/.config/grafana-lite-mcp/.env`, configures a
  `0700` persistent browser profile for fast SSO refresh, auto-installs Chromium if needed, runs
  interactive browser login or verifies `GRAFANA_TOKEN`, and prints the `mcpServers` JSON snippet).
  Leave MCP client configuration for the user to add manually. Never ask
  the user to paste passwords, cookies, or tokens into chat.
- Verify authentication with `grafana-lite-mcp auth status --verify`.
- Verify the MCP server initializes and lists its tools (20 tools by default, 19 with
  `--disable-tempo`, or a custom set via `--enabled-tools`/`--disable-tools`). Do not run live
  smoke tests or query dashboards unless the user asks.

## Validate changes

Run these before considering any change complete; all must pass clean:

```bash
uv run ruff format src tests
uv run ruff check src tests
uv run mypy src
uv run pytest -q
uv build
```

- `ruff` line length is 100; lint rules are `E`, `F`, `I`, `UP`, `B` (see `pyproject.toml`).
- `mypy --strict` on `src` — no untyped defs, no implicit `Any` leaks.
- Tests use `pytest-asyncio` in `auto` mode and `respx` for mocked HTTP; no live network access
  is required or expected in the default test run.
- `uv build` (hatchling) must succeed as a final packaging sanity check.
- `.github/workflows/ci.yml` runs this same gate (with `ruff format --check`) on push and PR.

## Live testing (optional, requires real auth)

Live smoke testing against a real Grafana instance requires an authenticated session:

```bash
grafana-lite-mcp auth login   # auto-discovers IdP hosts or uses GRAFANA_IDP_HOSTS from .env
grafana-lite-mcp auth status --verify
GRAFANA_LITE_ALLOW_LIVE_SMOKE=1 scripts/smoke_test.sh
```

Only do this when explicitly asked to live-test, and never commit `storage-state.json`,
`browser-profile/`, `.env`, or any cookie/session/token data — it is impersonation-capable and
must stay local.

## Conventions

- Commits: lowercase Conventional Commits (`feat`, `fix`, `refactor`, `perf`, `docs`, `test`,
  `chore`, `build`, `ci`, `style`, `revert`), imperative mood, no emojis, no AI/Copilot
  co-author trailers.
- This is a strictly read-only server: every tool must only ever perform safe, non-mutating
  Grafana API calls (`GET` for REST/metadata/reads, plus read-only `POST /api/ds/query` in
  `grafana_run_panel_query` and `grafana_query_datasource`, datasource-configured PromQL
  `POST /api/v1/query`, `/api/v1/query_range`, `/api/v1/series`, and `/api/v1/labels`, and Tempo
  `POST /api/v2/traces/diff`). Do not add tools or code paths that create, update, or delete
  Grafana resources.
- User-supplied strings that become part of an HTTP path (UIDs, label names, query IDs, etc.)
  must be validated against a strict allowlist regex before use — see `security.py`'s `UID_RE`
  and `server.py`'s `QUERY_ID_RE`/`PROMETHEUS_LABEL_RE` for the established pattern. Never rely on
  `urljoin`/proxy prefixing alone to contain unvalidated input.
- Never log, return, or embed raw cookies, tokens, or unsanitized upstream error bodies in tool
  responses; sanitize upstream error details (see `client.py`'s `400`/`422` handling) before
  surfacing them.
- Session cookies rotate (~10 min). `client.py` atomically merges rotated host-scoped cookies back
  into storage state and records its own write via `_last_state_mtime_ns` so a self-write is not
  mistaken for an external login and does not clear caches. Preserve that distinction. Grafana
  honours only the previous token, so a 401 may reload state and retry **exactly once**; never
  widen that into a retry loop.
- `auth status` must stay local and offline unless `--verify` is passed.
  `serve` must perform no network I/O, browser launch, or credential validation at startup (in-process
  keepalive starts only after the first live request completes).
