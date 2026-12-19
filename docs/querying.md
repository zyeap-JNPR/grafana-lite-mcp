# Prometheus, Loki, and Tempo querying

Discovery flow:
- **Prometheus**: `metric_names → label_names → label_values → query`
- **Loki**: `label_names (labels) → label_values (values) → series/patterns/stats → query`
- **Tempo** (`grafana_query_tempo`): `services → attribute_names (tag_names/tags) → attribute_values (tag_values) → search → metrics → trace`

When `datasource_uid` and `datasource_name` are omitted, Prometheus, Loki, and Tempo tools
automatically select the marked `isDefault` datasource or the sole datasource matching that type
(returning `INVALID_INPUT` if multiple non-default datasources match).

For existing PromQL/LogQL, use `grafana_get_dashboard(mode="panels")`, which discovers panels inside
(including collapsed) rows across both classic v1 (`dashboard.panels`) and v2 Dynamic
(`spec.elements`) schemas; narrow with `panel_ids`/`limit`/`page`, and use `query_only=true` to
omit empty row headers and UI-only target noise. To execute one or more panels directly with
dashboard template variables (including `$__all`/`allValue`, `=~`/`!~` multi-value formatting,
dynamic Prometheus `label_values(...)` queries, and formatters `:raw`, `:json`, `:csv`,
`:singlequote`, `:doublequote`, `:sqlstring`, `:percentencode`, `:pipe`, `:regex`, `:glob`, and
`:text`), panel/target `interval` (`$min_interval`), macros (`$__from`, `$__to`, `$__auto`,
`$__interval`, `$__interval_ms`, `$__rate_interval` = `max(step + scrape, 4 * scrape)`,
`$__range`, `$__range_s`, `$__range_ms`), and server-side `__expr__` expressions resolved, use
`grafana_run_panel_query(dashboard_uid, panel_id=..., panel_ids=[...], variables=...)`. Instant
panel targets (`instant: True` with `range: False`) run as instant queries at the end of the time
range. Non-Prometheus/Loki, non-`__expr__` targets are pre-batched into a single `POST /api/ds/query`
call per panel. Target failures are isolated per `refId` so one broken query never aborts sibling
targets or panels. `property` accepts bounded JSONPath (indexes, wildcards, quoted keys) but rejects
recursive descent, filters, scripts, unions, and slices.

## CLI usage

Alongside MCP calls, direct CLI subcommands invoke the same read-only handlers without MCP session
overhead:

- `grafana-lite-mcp query prom|loki|tempo|panel|ds` — shorthand runners for PromQL, LogQL, Tempo
  (`--mode`, `--trace-id`, `--compare-trace-id`, `--query`, `--format`),
  dashboard panels (`--panel-id`, `--var key=value`), and generic datasource queries or schema
  hints (`--mode query|schema`, `--queries`, `--org-id`).
- `grafana-lite-mcp call <tool_name> [--args <json>] [--arg key=value]` — invoke any registered
  MCP tool directly from the CLI.
- `grafana-lite-mcp tools [--category <name>] [--enabled-tools ...] [--disable-tools ...] [--json]`
  — list available read-only tools offline (with optional full JSON input schemas).

## Generic datasource querying

Use `grafana_query_datasource` for datasources beyond Prometheus, Loki, and Tempo (for example SQL
or plugin datasources):

- `mode="schema"` returns datasource metadata and query-shape hints for the datasource type.
- `mode="query"` runs strictly read-only `POST /api/ds/query` with 1–20 query objects, optional
  `org_id` (positive integer), and `max_data_points` (1–5000). SQL datasources and explicit SQL
  fields (`rawSql`/`rawSQL`/`sql`) are checked by a comment- and quote-aware read-only SQL allowlist
  (single `SELECT`/`WITH`/`SHOW`/`DESCRIBE`/`EXPLAIN` statement, no mutating clauses, `INTO`, or
  row locks), and non-`GET` HTTP methods in `method` or `url_options.method` are blocked. Configure
  read-only database credentials on the Grafana datasource as the authoritative enforcement boundary.

## Tempo querying

`grafana_query_tempo` supports `services`, `attribute_names` (`tag_names`/`tags`),
`attribute_values` (`tag_values`), `search`, `exceptions`, `diff`, `metrics`, and `trace`:

- `format="auto"|"json"`: when `format="auto"`,
  `trace`, `search`, and `exceptions` send `Accept: application/vnd.grafana.llm, application/json`.
  When Grafana responds with `application/vnd.grafana.llm` (including `+json`) or `text/plain`,
  the client returns `{"format": "llm", "content": ...}` with recursive key/URL redaction applied
  to JSON payloads and URL redaction applied to plain text.
- `mode="exceptions"` searches for error/exception traces (`{ status = error || event:name = "exception" }`),
  optionally narrowed by a service name or TraceQL expression in `query`.
- `mode="diff"` sends read-only `POST /api/v2/traces/diff` with `base` and `compare` objects
  identifying `trace_id` and `compare_trace_id`.

## Time parsing and date-math

`start`, `end`, and `time` accept:
- RFC3339 / ISO-8601 timestamps (`2026-10-01T00:00:00Z`)
- Unix epoch seconds or milliseconds (`1700000000`, `1700000000000`)
- Grafana relative expressions with single or compound durations (`now`, `now-15m`, `now-1h30m`,
  `now-500ms`, `now+1h`) across `ms`, `s`, `m`, `h`, `d`, `w`, `M` (30d), `y` (365d)
- Date-math unit rounding (`now/d`, `now-1d/d`, `now/h`, `now/w`, `now/M`, `now/y`), rounding to
  the start of the UTC period for `start`/`time` and the end of the UTC period for `end`.

## Request shape

`time`-only requests are instant queries; `start`/`end` selects a range (auto step within
`max_points` if unset). Legacy `queries` batches up to 10 deduplicated entries
(`max_concurrency` 1–3). Prometheus also accepts up to 30 `query_specs`, each with a stable `id`
and per-query overrides (`start`, `end`, `time`, `step`, `max_series`, `max_points`,
`result_mode`, `topk_limit`, `compare_offset`, `histogram_boundary`, `histogram_quantiles`).
Expanded current/prior requests are capped at 30 realized requests (30 plain specs or 15
comparisons). A batch resolves its datasource once under a scaled shared deadline
(`min(120s, timeout_seconds * waves)` while still capping each individual HTTP request at
`timeout_seconds`) and returns per-query errors without hiding successful results.

A plan resolves relative or omitted times against one UTC anchor. Fixed timestamps
remain recommended for reports. Each result includes an `execution` object with
the resolved datasource UID, normalized instant time or range start/end/step,
result mode, limits and comparison/histogram options. Save it with the query ID,
query and sanitized data for replay; an unresolved datasource is `null` on lookup
failure, never a successful fallback.

Range endpoints are inclusive: point count is `floor((end-start)/step) + 1`.
Automatic steps and explicit-step validation both honor `max_points`. For seven
daily buckets evaluated at report end, start six days before end, not seven.
This controls query samples, not the lookback inside each PromQL expression.

Metric-name discovery forwards `matchers`. Metadata requests ask for an upstream
limit of 200 items; local `page`/`limit` paginate the returned result, not the whole backend.
`meta.completeness="unknown"` means the upstream limit was reached or warnings were
returned, even if local `has_more=false`. Narrow matchers/time bounds rather than
assuming a complete topic census or issuing an unbounded fallback.

## Response shape and result modes

Responses report normalized time bounds, step, query/result type, series/point counts, upstream
warnings, and monotonic `elapsed_ms`; metadata distinguishes source/returned/dropped series and
flags truncation. `value`/`zero`/`missing`/`non_finite` states are preserved rather than silently
dropped.

- `compare` truly re-queries the prior window (via `compare_offset`, default `7d`) and returns
  current/prior values, states, absolute and percent change — it does not diff two samples of one
  matrix. `meta.comparison` reports prior/comparison/returned/dropped series counts and truncation,
  and top-level `meta` reflects the returned comparison rows.
- `histogram` validates cumulative bucket ordering and `+Inf`, and clamps cumulative bucket counts
  monotonically before interpolation (matching PromQL on counter resets). Set `histogram_boundary`
  (e.g. `1000`) for share-under-threshold, or `histogram_quantiles` (e.g. `[0.5, 0.95, 0.99]`) for
  linear-interpolation `histogram_quantile`-style values (`0.5` / `50%`, `0.95` / `95%`,
  `0.99` / `99%`, ...). `meta.analysis` reports group/returned/dropped counts and truncation.
- `histogram` and `topk_series` always analyze the full upstream response before truncating
  output, so limits never hide the top-ranked series or split a histogram. For `topk_series`,
  top-level `meta` reports `returned_series_count`, `dropped_series_count`, and `truncated` matching
  the ranked subset.

Prometheus-compatible datasource types: Prometheus, Mimir, Cortex, Thanos, VictoriaMetrics. Query
routes default to GET; when a datasource configures `httpMethod="POST"`, the server uses POST only
on endpoints that accept POST in Prometheus/Thanos (`/api/v1/query`, `/api/v1/query_range`,
`/api/v1/series`, `/api/v1/labels`) and keeps GET for `/api/v1/label/<name>/values` and
`/api/v1/metadata`. Grafana `400`/`422` responses return sanitized `INVALID_INPUT` details — raw
query text and upstream error bodies are never echoed back.

Loki rejects empty `{}` selectors (no whole-tenant scans). `sample` mode returns at most 10 streams
× 10 lines, parses JSON objects or quoted logfmt pairs (unquoting single/double-quoted values), and
hoists shared labels into `common_labels` when multiple streams are returned. When a non-metric
Loki query hits `limit`, `meta.truncated` and `meta.limit_reached` are set to `true`, and `count` /
`rate` modes include `limit_reached` with a warning suggesting LogQL `count_over_time()` for exact
server-side totals.

## Alerting, discovery, screenshots, and response limits

- `grafana_alerting`: `label_selectors` supports `=`, `!=`, `=~`, and `!~` (full-match regex) across
  rules and instances. When Grafana's ruler runtime state cannot be loaded during `rules` or `rule`
  queries, the response includes a `warnings` list instead of failing. `instances` unwraps
  `data.alerts` and applies `state` and `label_selectors` filtering. `mode="notification_groups"`
  reads `/api/alertmanager/<target>/api/v2/alerts/groups`.
- `grafana_search_dashboards`: uses native `/api/search` pagination (`limit`/`page`) and supports
  `folder_path` traversal (resolving matching folder UIDs recursively, up to 50).
- `grafana_folders(mode="list")`: supports client-side case-insensitive `query` filtering on folder
  titles.
- `grafana_current_user(include_permissions=True)`: also fetches
  `/api/access-control/user/permissions`.
- `grafana_dashboard_screenshot(prefer_server_render=True, org_id=...)`: tries Grafana Image
  Renderer (`/render/d/...` or `/render/d-solo/...`) first, validates `image/png` content type and
  PNG magic bytes, and falls back to isolated Playwright Chromium on `NOT_FOUND`, `FORBIDDEN`,
  `UPSTREAM_ERROR`, or `TIMEOUT`.
- `GRAFANA_MAX_RESPONSE_CHARS`: environment override controlling the response-size truncation cap
  used by `_limited(...)`.

## Example: Prometheus comparison and histogram plan

```json
{
  "datasource_uid": "prometheus-demo",
  "query_specs": [
    {
      "id": "requests.compare",
      "query": "sum by (status) (increase(http_requests_total{job=\"api\"}[7d]))",
      "time": "now",
      "result_mode": "compare",
      "compare_offset": "7d"
    },
    {
      "id": "latency.histogram",
      "query": "sum by (le) (increase(http_request_duration_seconds_bucket{job=\"api\"}[7d]))",
      "time": "now",
      "result_mode": "histogram",
      "histogram_quantiles": [0.5, 0.95, 0.99]
    }
  ]
}
```
