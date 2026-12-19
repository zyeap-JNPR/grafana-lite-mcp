---
name: grafana-lite
description: Read-only Grafana observability via grafana-lite-mcp CLI (zero MCP schema overhead) or slim MCP toolsets. Query Prometheus/Mimir, Loki, Tempo, dashboards, panels, alerts, screenshots, and arbitrary read-only datasources.
---

# grafana-lite

Fast, strictly read-only access to Grafana using cookie-based SSO or `GRAFANA_TOKEN`. All operations only perform non-mutating reads (`GET` REST/metadata endpoints, plus read-only `POST /api/ds/query` and datasource-configured PromQL `POST /api/v1/query*`).

## CLI-First vs. MCP Mode

Prefer the `grafana-lite-mcp` CLI over attaching the full MCP server when shell access is available:

- **CLI (default for agents):** zero upfront MCP schema tokens in context, direct JSON output you can pipe into `jq` or scripts, and identical server logic under the hood.
- **MCP (slim toolsets only when needed):** restrict registered tools with `--enabled-tools` / `--disable-tools` (or env vars `GRAFANA_ENABLED_TOOLS` / `GRAFANA_DISABLED_TOOLS`). Both accept tool names or category names. Pass `--disable-tempo` to omit `grafana_query_tempo`.

```bash
# Minimal MCP server with only core + dashboards + Prometheus tools
grafana-lite-mcp serve --enabled-tools core,dashboards,prometheus

# Or drop rarely used heavy categories
grafana-lite-mcp serve --disable-tools browser,raw
```

Pass the global `--env-file /path/to/.env` flag before any subcommand to override automatic `.env` discovery (useful for multi-instance Grafana setups).

## Authentication & Safety

Never print, inspect, or paste `.env`, `storage-state.json`, cookies, or tokens into chat or logs.

```bash
# Offline local check (no network I/O)
grafana-lite-mcp auth status

# Live verification against /api/user
grafana-lite-mcp auth status --verify

# Refresh an expired SSO session (uses persistent profile if configured)
grafana-lite-mcp auth refresh

# First-time setup (auto-discovers IdP hosts and writes 0600 ~/.config/grafana-lite-mcp/.env)
grafana-lite-mcp init --url https://grafana.example.com
```

Additional auth commands: `auth login` (optional `--idp-host`, `--persistent-profile`), `auth logout` (add `--all` to remove the persistent browser profile).

If a command returns `AUTH_EXPIRED`, run `grafana-lite-mcp auth refresh` (headless first if a persistent profile exists, falling back to interactive browser sign-in) and retry once.

## Tool Discovery (Offline)

List available tools and categories without any network call:

```bash
grafana-lite-mcp tools
grafana-lite-mcp tools --category prometheus
grafana-lite-mcp tools --enabled-tools core,loki
grafana-lite-mcp tools --json --pretty   # includes full JSON input schemas
```

Categories (`TOOL_CATEGORIES`):

| Category | Tools |
| --- | --- |
| `core` | `grafana_health`, `grafana_current_user`, `grafana_auth_status`, `grafana_list_datasources`, `grafana_build_link` |
| `dashboards` | `grafana_search_dashboards`, `grafana_get_dashboard`, `grafana_run_panel_query`, `grafana_folders` |
| `prometheus` | `grafana_query_prometheus`, `grafana_prometheus_metadata` |
| `loki` | `grafana_query_loki`, `grafana_loki_metadata` |
| `tempo` | `grafana_query_tempo` |
| `alerting` | `grafana_alerting` |
| `annotations` | `grafana_annotations` |
| `browser` | `grafana_dashboard_screenshot`, `grafana_browser_page_info` |
| `datasource` | `grafana_query_datasource` |
| `raw` | `grafana_raw_api` |

## Query Recipes

### 1. Prometheus / Mimir (`query prom`)

Default `--mode` is `compact`. Supported modes: `raw`, `compact`, `min`, `max`, `avg`, `sum`, `first`, `last`, `summary`, `change`, `compare`, `histogram`, `topk_series`.

```bash
# Compact summary of current error rate over 1h
grafana-lite-mcp query prom 'sum(rate(http_requests_total{status=~"5.."}[5m]))' \
  --start now-1h --end now --mode summary

# Top 5 noisy series
grafana-lite-mcp query prom 'sum by (service) (rate(http_requests_total[5m]))' \
  --start now-30m --mode topk_series --topk 5

# Compare current window vs. 7d ago
grafana-lite-mcp query prom 'sum(rate(http_requests_total[5m]))' \
  --start now-1h --end now --mode compare --compare-offset 7d

# Quantiles (use decimal values such as 0.95 for 95%) via call
grafana-lite-mcp call grafana_query_prometheus --args '{
  "query": "http_request_duration_seconds_bucket",
  "start": "now-1h",
  "end": "now",
  "result_mode": "histogram",
  "histogram_quantiles": [0.5, 0.95, 0.99]
}'
```

Key flags: `--uid`, `--name`, `--start`, `--end`, `--step`, `--time` (instant), `--mode`, `--compare-offset`, `--topk`, `--max-series`, `--max-points`, `--pretty`.

### 2. Loki (`query loki`)

Default `--start` is `now-15m`, `--end` is `now`, `--limit` is `100`, `--direction` is `backward`, `--mode` is `raw`. Supported modes: `raw`, `count`, `sample`, `top_streams`, `count_by_labels`, `sample_errors`, `rate`.

```bash
# Count error lines before fetching log payloads
grafana-lite-mcp query loki '{app="api"} |= "error"' --start now-1h --mode count

# Pull representative error samples
grafana-lite-mcp query loki '{app="api"} |= "error"' --start now-1h --mode sample_errors --limit 20

# Find the noisiest streams
grafana-lite-mcp query loki '{env="prod"}' --start now-30m --mode top_streams
```

Key flags: `--uid`, `--name`, `--start`, `--end`, `--limit`, `--direction`, `--instant`, `--mode`, `--step`, `--pretty`.

### 3. Tempo (`query tempo`)

Default `--mode` is `search`, `--limit` is `20`, `--format` is `auto`. Supported modes: `trace`, `search`, `metrics`, `attribute_names`, `attribute_values`, `tags`, `tag_names`, `tag_values`, `services`, `diff`, `exceptions`.

```bash
# Search slow or failing traces (LLM-optimized output by default)
grafana-lite-mcp query tempo --mode search --query '{ status = error }' --start now-1h --limit 10

# Inspect one trace in compact format
grafana-lite-mcp query tempo --mode trace --trace-id <TRACE_ID> --format auto

# Extract exceptions across matching traces
grafana-lite-mcp query tempo --mode exceptions --query '{ resource.service.name = "api" }' --start now-1h

# Diff two traces to spot latency/span regressions
grafana-lite-mcp query tempo --mode diff --trace-id <BASE_ID> --compare-trace-id <SLOW_ID>
```

Key flags: `--mode`, `--uid`, `--name`, `--trace-id`, `--compare-trace-id`, `--query`, `--tag`, `--start`, `--end`, `--limit`, `--step`, `--format` (`auto` | `json`), `--pretty`.

### 4. Dashboard Panels (`query panel`)

Default `--mode` is `compact`. Repeat `--panel-id` and `--var key=value` as needed.

```bash
grafana-lite-mcp query panel <DASHBOARD_UID> \
  --panel-id 4 --panel-id 7 \
  --start now-6h --end now \
  --var env=prod --var service=api \
  --mode summary
```

### 5. Generic Read-Only Datasources (`query ds`)

Runs strictly read-only `/api/ds/query` (SQL uses a single-statement read-only allowlist such as `SELECT`/`WITH`; Infinity allows `GET` only; configure read-only DB credentials on the datasource as the real control) or returns query schema hints with `--mode schema`.

```bash
# Discover expected query fields for a datasource
grafana-lite-mcp query ds <DS_UID> --mode schema

# Execute a read-only SQL query on a specific org with explicit time bounds
grafana-lite-mcp query ds <DS_UID> --start now-1h --end now --org-id 2 \
  --queries '[{"refId":"A","rawSql":"SELECT now() AS time, count(*) AS total FROM events","format":"table","rawQuery":true}]'
```

## Generic Tool Calls (`call`)

Use `grafana-lite-mcp call <tool_name>` with `--args '<json>'` or repeatable `--arg key=value`:

```bash
# Search dashboards (limit 1-200)
grafana-lite-mcp call grafana_search_dashboards --arg query=webhooks --arg type=dash-db --arg limit=20

# Inspect dashboard structure before fetching panels
grafana-lite-mcp call grafana_get_dashboard --arg dashboard_uid=<UID> --arg mode=summary
grafana-lite-mcp call grafana_get_dashboard --arg dashboard_uid=<UID> --arg mode=panels --arg query_only=true --arg panel_ids=4,7

# Alerting (modes: rules, rule, versions, contact_points, policies, mute_timings, silences, instances, notification_groups)
grafana-lite-mcp call grafana_alerting --arg mode=rules --arg state=firing

# Capture a dashboard or panel PNG (server renderer preferred, falls back to isolated Chromium)
grafana-lite-mcp call grafana_dashboard_screenshot \
  --args '{"dashboard_uid":"<UID>","panel_id":4,"from_time":"now-3h","to_time":"now","theme":"dark"}'

# List datasources for a specific org
grafana-lite-mcp call grafana_list_datasources --arg org_id=2 --arg type=prometheus
```

## Guardrails for Token Efficiency & Accuracy

- **Avoid `raw` by default.** Use Prometheus `summary`, `compact`, `topk_series`, or `compare` first; only drop to `raw` when you need exact timestamps or individual samples.
- **Aggregate logs before reading.** Use Loki `count`, `sample`, `sample_errors`, or `top_streams` to narrow scope before requesting `raw` lines.
- **Keep Tempo compact.** Prefer `--format auto` (LLM-optimized) and use `--mode exceptions` or `--mode diff` instead of dumping full JSON traces.
- **Start with dashboard summaries.** Call `grafana_get_dashboard` with `mode=summary` or `mode=panels` + `query_only=true` instead of `mode=raw`.
- **Specify `org_id` in multi-org instances.** Supported on `grafana_list_datasources`, `grafana_query_datasource`, `grafana_dashboard_screenshot`, and `grafana_raw_api`.
- **Use `%` or decimal quantiles** (e.g., `95%` / `0.95`) in summaries and `histogram_quantiles` rather than `p`-prefixed percentile shorthand.
- **Compose with `jq`.** Omit `--pretty` when piping output to `jq` or scripts for compact parsing.
- **Stay read-only.** Do not attempt mutating SQL, non-`GET` Infinity requests, or write REST calls; the server enforces read-only guards alongside read-only datasource credentials.
