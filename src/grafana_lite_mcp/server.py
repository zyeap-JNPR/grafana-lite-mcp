from __future__ import annotations

import asyncio
import errno
import json
import logging
import math
import os
import re
import time as monotonic_time
from collections import defaultdict
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Literal, NotRequired, Required, TypedDict, TypeVar, cast
from urllib.parse import quote, urlencode, urljoin

from mcp.server.fastmcp import FastMCP

from .browser import page_info, render_url, screenshot
from .client import GrafanaClient, normalize_org_id
from .config import load_config
from .models import ToolError
from .security import raw_api_path, safe_output_path
from .security import uid as valid_uid
from .timeparse import parse_duration, parse_time, time_range

LOG = logging.getLogger(__name__)
PROMETHEUS_TYPES = ("prometheus", "mimir", "cortex", "thanos", "victoriametrics")
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_DEFAULT_MAX_RESPONSE_CHARS = 250_000
_MIN_MAX_RESPONSE_CHARS = 10_000
_F = TypeVar("_F", bound=Callable[..., Any])
DashboardSearchType = Literal["dash-db", "dash-folder"]
DashboardMode = Literal["summary", "panels", "versions", "property", "raw"]
PrometheusResultMode = Literal[
    "raw",
    "compact",
    "min",
    "max",
    "avg",
    "sum",
    "first",
    "last",
    "summary",
    "change",
    "compare",
    "histogram",
    "topk_series",
]
PrometheusMetadataMode = Literal[
    "metric_names",
    "label_names",
    "label_values",
    "metric_metadata",
    "series",
    "metrics",
    "labels",
    "values",
    "metadata",
]
LokiDirection = Literal["backward", "forward"]
LokiResultMode = Literal[
    "raw",
    "count",
    "sample",
    "top_streams",
    "count_by_labels",
    "sample_errors",
    "rate",
]
LokiMetadataMode = Literal[
    "label_names",
    "label_values",
    "series",
    "stats",
    "patterns",
    "labels",
    "values",
]
AlertingMode = Literal[
    "rules",
    "rule",
    "versions",
    "contact_points",
    "policies",
    "mute_timings",
    "silences",
    "instances",
    "notification_groups",
]
FoldersMode = Literal["list", "get"]
AnnotationsMode = Literal["list", "tags"]
AnnotationEventType = Literal["alert", "annotation"]
LinkKind = Literal["dashboard", "panel", "explore"]
ScreenshotTheme = Literal["light", "dark"]
TempoMode = Literal[
    "trace",
    "search",
    "metrics",
    "attribute_names",
    "attribute_values",
    "tags",
    "tag_names",
    "tag_values",
    "services",
    "diff",
    "exceptions",
]
TempoFormat = Literal["auto", "json"]
DatasourceQueryMode = Literal["query", "schema"]
TOOL_CATEGORIES: dict[str, tuple[str, ...]] = {
    "core": (
        "grafana_health",
        "grafana_current_user",
        "grafana_auth_status",
        "grafana_list_datasources",
        "grafana_build_link",
    ),
    "dashboards": (
        "grafana_search_dashboards",
        "grafana_get_dashboard",
        "grafana_run_panel_query",
        "grafana_folders",
    ),
    "prometheus": (
        "grafana_query_prometheus",
        "grafana_prometheus_metadata",
    ),
    "loki": (
        "grafana_query_loki",
        "grafana_loki_metadata",
    ),
    "tempo": ("grafana_query_tempo",),
    "alerting": ("grafana_alerting",),
    "annotations": ("grafana_annotations",),
    "browser": (
        "grafana_dashboard_screenshot",
        "grafana_browser_page_info",
    ),
    "datasource": ("grafana_query_datasource",),
    "raw": ("grafana_raw_api",),
}
ALL_TOOL_NAMES: frozenset[str] = frozenset(
    name for names in TOOL_CATEGORIES.values() for name in names
)
_SQL_DATASOURCE_SUBSTRINGS = (
    "postgres",
    "mysql",
    "mssql",
    "sql",
    "clickhouse",
    "bigquery",
    "athena",
    "redshift",
    "snowflake",
    "trino",
    "presto",
    "duckdb",
    "sqlite",
    "oracle",
    "mariadb",
    "cockroach",
    "databricks",
    "vertica",
    "hana",
    "teradata",
    "synapse",
    "spanner",
)
_EXPLICIT_SQL_KEYS = frozenset({"rawsql", "sql"})
_GENERIC_SQL_KEYS = frozenset({"query", "querytext", "statement"})
_READONLY_SQL_START = frozenset(
    {"SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "VALUES", "TABLE"}
)
_READONLY_EXPLAIN_INNER = frozenset({"SELECT", "WITH", "VALUES", "TABLE"})
_FORBIDDEN_INNER_SQL = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "CREATE",
        "MERGE",
        "UPSERT",
        "INTO",
        "OUTFILE",
        "DUMPFILE",
        "GRANT",
        "REVOKE",
        "COPY",
        "EXEC",
        "EXECUTE",
        "CALL",
    }
)
_DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_DATASOURCE_SCHEMA_HINTS: dict[str, dict[str, Any]] = {
    "prometheus": {
        "fields": ["expr", "instant", "range", "interval"],
        "example": {"refId": "A", "expr": "up", "instant": True},
        "note": "Prefer grafana_query_prometheus for PromQL analysis modes.",
    },
    "loki": {
        "fields": ["expr", "maxLines", "direction"],
        "example": {"refId": "A", "expr": '{app="api"} |= "error"', "maxLines": 100},
        "note": "Prefer grafana_query_loki for LogQL analysis modes.",
    },
    "tempo": {
        "fields": ["queryType", "query", "limit"],
        "example": {
            "refId": "A",
            "queryType": "traceql",
            "query": "{ status = error }",
            "limit": 20,
        },
        "note": "Prefer grafana_query_tempo for TraceQL and trace inspection.",
    },
    "sql": {
        "types": [
            "postgres",
            "mysql",
            "mssql",
            "grafana-postgresql-datasource",
            "grafana-clickhouse-datasource",
            "grafana-bigquery-datasource",
        ],
        "fields": ["rawSql", "format", "rawQuery"],
        "example": {
            "refId": "A",
            "rawSql": "SELECT now() AS time, 1 AS value",
            "format": "table",
            "rawQuery": True,
        },
        "note": "Read-only SELECT/WITH queries only; mutating SQL verbs are blocked.",
    },
    "cloudwatch": {
        "fields": ["queryMode", "namespace", "metricName", "dimensions", "statistic", "expression"],
        "example": {
            "refId": "A",
            "queryMode": "Metrics",
            "namespace": "AWS/EC2",
            "metricName": "CPUUtilization",
            "statistic": "Average",
        },
    },
    "elasticsearch": {
        "types": ["elasticsearch", "grafana-opensearch-datasource"],
        "fields": ["query", "metrics", "bucketAggs", "timeField"],
        "example": {"refId": "A", "query": "status:500", "timeField": "@timestamp"},
    },
    "influxdb": {
        "fields": ["query", "rawQuery", "resultFormat"],
        "example": {
            "refId": "A",
            "query": 'from(bucket:"prod") |> range(start: -1h) |> limit(n: 20)',
        },
    },
    "graphite": {
        "fields": ["target"],
        "example": {"refId": "A", "target": "summarize(stats.counters.api.errors, '5m', 'sum')"},
    },
    "infinity": {
        "types": ["yesoreyeram-infinity-datasource"],
        "fields": ["type", "source", "url", "url_options", "root_selector", "columns"],
        "example": {
            "refId": "A",
            "type": "json",
            "source": "url",
            "url": "https://example.test/api",
            "url_options": {"method": "GET"},
        },
        "note": "Only GET requests are permitted.",
    },
}
_REGEX_META_RE = re.compile(r"([\\^$.|?*+()\[\]{}])")
_EMPTY_LOKI_SELECTOR_RE = re.compile(r"^\s*\{\s*\}(?:\s*(?:\||$))")
_LOGFMT_PAIR_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)=("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[^\s]+)'
)
_LABEL_SELECTOR_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*(=~|!~|!=|=)\s*(.*)\s*$")
PROMETHEUS_RESULT_MODES = {
    "raw",
    "compact",
    "min",
    "max",
    "avg",
    "sum",
    "first",
    "last",
    "summary",
    "change",
    "compare",
    "histogram",
    "topk_series",
}
MAX_LEGACY_QUERIES = 10
MAX_QUERY_SPECS = 30
MAX_QUERY_REQUESTS = 30
MAX_BATCH_DEADLINE_SECONDS = 120.0
QUERY_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
PROMETHEUS_LABEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")
_REGEX_CONTEXT_RE = re.compile(r'(?:=~|!~)\s*["\'`]?[(\^\s]*$')


def _batch_timeout_seconds(base_timeout: float, request_count: int, max_concurrency: int) -> float:
    waves = max(1, math.ceil(request_count / max(1, max_concurrency)))
    return min(MAX_BATCH_DEADLINE_SECONDS, base_timeout * waves)


class PrometheusQuerySpec(TypedDict, total=False):
    id: NotRequired[str]
    query: Required[str]
    start: NotRequired[str]
    end: NotRequired[str]
    time: NotRequired[str]
    step: NotRequired[int]
    max_series: NotRequired[int]
    max_points: NotRequired[int]
    result_mode: NotRequired[PrometheusResultMode]
    topk_limit: NotRequired[int]
    compare_offset: NotRequired[str]
    histogram_boundary: NotRequired[float]
    histogram_quantiles: NotRequired[list[float]]


LOKI_RESULT_MODES = {
    "raw",
    "count",
    "sample",
    "top_streams",
    "count_by_labels",
    "sample_errors",
    "rate",
}


def _error(error: ToolError) -> dict[str, Any]:
    return error.response()


def _max_response_chars() -> int:
    raw = os.environ.get("GRAFANA_MAX_RESPONSE_CHARS", "").strip()
    if not raw:
        return _DEFAULT_MAX_RESPONSE_CHARS
    try:
        parsed = int(raw)
    except ValueError:
        return _DEFAULT_MAX_RESPONSE_CHARS
    return max(_MIN_MAX_RESPONSE_CHARS, parsed)


def _limited(value: Any, limit: int = 100) -> dict[str, Any]:
    if isinstance(value, list):
        cut = value[:limit]
        return {
            "items": cut,
            "has_more": len(value) > len(cut),
            "truncated": len(value) > len(cut),
            **({"truncation_reason": "item limit"} if len(value) > len(cut) else {}),
        }
    encoded = json.dumps(value, separators=(",", ":"), default=str)
    if len(encoded) > _max_response_chars():
        return {
            "error_code": "TRUNCATED",
            "message": "Response exceeded size cap.",
            "truncated": True,
            "truncation_reason": "response size",
        }
    return {"data": value, "truncated": False}


def _resolve_enabled_tools(
    enable_tempo: bool,
    enabled_tools: Iterable[str] | None,
    disabled_tools: Iterable[str] | None,
) -> set[str]:
    def _expand(tokens: Iterable[str]) -> set[str]:
        expanded: set[str] = set()
        for raw in tokens:
            token = raw.strip().lower()
            if not token:
                continue
            if token in TOOL_CATEGORIES:
                expanded.update(TOOL_CATEGORIES[token])
            elif token in ALL_TOOL_NAMES:
                expanded.add(token)
            else:
                raise ToolError(
                    "INVALID_INPUT",
                    f"Unknown tool or category: {raw!r}.",
                    f"Valid categories: {', '.join(sorted(TOOL_CATEGORIES))}.",
                )
        return expanded

    active = _expand(enabled_tools) if enabled_tools is not None else set(ALL_TOOL_NAMES)
    if not enable_tempo:
        active.discard("grafana_query_tempo")
    if disabled_tools:
        active -= _expand(disabled_tools)
    return active


def _is_sql_datasource(datasource_type: str | None) -> bool:
    if not datasource_type:
        return False
    lowered = datasource_type.lower()
    return any(part in lowered for part in _SQL_DATASOURCE_SUBSTRINGS)


def _tokenize_sql(sql: str) -> list[str]:
    """Tokenize SQL outside quotes and comments; fails closed on unclosed delimiters."""
    tokens: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "#":
            raise ToolError(
                "FORBIDDEN",
                "SQL '#' token is not permitted outside string literals.",
                "Use standard '--' comments and plain read-only SQL.",
            )
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            if i + 2 < n and sql[i + 2] == "!":
                raise ToolError(
                    "FORBIDDEN",
                    "Executable SQL comments (/*! ... */) are not permitted.",
                    "Provide a valid read-only SQL query.",
                )
            i += 2
            closed_comment = False
            while i < n:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    raise ToolError(
                        "FORBIDDEN",
                        "Nested SQL block comments are not permitted.",
                        "Provide a valid read-only SQL query.",
                    )
                if sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    i += 2
                    closed_comment = True
                    break
                i += 1
            if not closed_comment:
                raise ToolError(
                    "FORBIDDEN",
                    "Unclosed SQL block comment is not permitted.",
                    "Provide a valid read-only SQL query.",
                )
            continue
        if ch in {"'", '"', "`"}:
            quote_ch = ch
            i += 1
            closed = False
            while i < n:
                cur = sql[i]
                if cur == "\\" and quote_ch != "`":
                    j = i
                    while j < n and sql[j] == "\\":
                        j += 1
                    if j < n and sql[j] == quote_ch:
                        raise ToolError(
                            "FORBIDDEN",
                            "Backslash-escaped quotes in SQL literals are not permitted.",
                            "Use standard doubled quotes ('' or \"\") instead.",
                        )
                    i = j
                    continue
                if cur == quote_ch:
                    if i + 1 < n and sql[i + 1] == quote_ch:
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ToolError(
                    "FORBIDDEN",
                    "Unclosed SQL string or identifier literal is not permitted.",
                    "Provide a valid read-only SQL query.",
                )
            tokens.append("<STR>" if quote_ch == "'" else "<IDENT>")
            continue
        if ch == "$":
            tag_match = _DOLLAR_TAG_RE.match(sql, i)
            if tag_match is not None:
                tag = tag_match.group(0)
                end_pos = sql.find(tag, tag_match.end())
                if end_pos == -1:
                    raise ToolError(
                        "FORBIDDEN",
                        "Unclosed dollar-quoted SQL literal is not permitted.",
                        "Provide a valid read-only SQL query.",
                    )
                i = end_pos + len(tag)
                tokens.append("<STR>")
                continue
        if ch in {";", "(", ")"}:
            tokens.append(ch)
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            tokens.append(sql[start:i].upper())
            continue
        tokens.append(ch)
        i += 1
    return tokens


def _validate_readonly_sql(raw_sql: str) -> None:
    tokens = _tokenize_sql(raw_sql)
    while tokens and tokens[-1] == ";":
        tokens.pop()
    if not tokens:
        return
    if ";" in tokens:
        raise ToolError(
            "FORBIDDEN",
            "Multiple SQL statements are not permitted.",
            "This server is strictly read-only; run a single SELECT or WITH query.",
        )
    if tokens[0] not in _READONLY_SQL_START:
        raise ToolError(
            "FORBIDDEN",
            f"SQL statement starting with '{tokens[0]}' is not permitted.",
            "This server is strictly read-only; use SELECT, WITH, SHOW, DESCRIBE, or EXPLAIN.",
        )
    if tokens[0] == "EXPLAIN":
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"ANALYZE", "ANALYSE"}:
                raise ToolError(
                    "FORBIDDEN",
                    "EXPLAIN ANALYZE is not permitted.",
                    "Use plain EXPLAIN without ANALYZE.",
                )
            if tok == "(":
                depth = 1
                idx += 1
                while idx < len(tokens) and depth > 0:
                    if tokens[idx] in {"ANALYZE", "ANALYSE"}:
                        raise ToolError(
                            "FORBIDDEN",
                            "EXPLAIN ANALYZE is not permitted.",
                            "Use plain EXPLAIN without ANALYZE.",
                        )
                    if tokens[idx] == "(":
                        depth += 1
                    elif tokens[idx] == ")":
                        depth -= 1
                    idx += 1
                continue
            if tok in {"VERBOSE", "COSTS", "SETTINGS", "BUFFERS", "WAL", "TIMING", "SUMMARY"}:
                idx += 1
                continue
            if tok == "FORMAT" and idx + 1 < len(tokens):
                idx += 2
                continue
            break
        if idx >= len(tokens) or tokens[idx] not in _READONLY_EXPLAIN_INNER:
            bad = tokens[idx] if idx < len(tokens) else "EXPLAIN"
            raise ToolError(
                "FORBIDDEN",
                f"EXPLAIN target '{bad}' is not permitted.",
                "EXPLAIN may only wrap SELECT, WITH, VALUES, or TABLE queries.",
            )
    for pos, tok in enumerate(tokens):
        if tok in _FORBIDDEN_INNER_SQL:
            raise ToolError(
                "FORBIDDEN",
                f"Mutating SQL keyword '{tok}' is not permitted.",
                "This server is strictly read-only; use SELECT or WITH queries.",
            )
        if tok == "FOR" and pos + 1 < len(tokens):
            nxt = tokens[pos + 1]
            if nxt == "SHARE" or (
                nxt == "KEY" and pos + 2 < len(tokens) and tokens[pos + 2] == "SHARE"
            ):
                raise ToolError(
                    "FORBIDDEN",
                    "Row-locking SQL clause 'FOR SHARE' is not permitted.",
                    "This server is strictly read-only; remove locking clauses.",
                )


def _validate_readonly_ds_queries(
    queries: list[dict[str, Any]], *, datasource_type: str | None = None
) -> None:
    if not queries or len(queries) > 20:
        raise ToolError(
            "INVALID_INPUT",
            "Invalid datasource queries list.",
            "Provide between 1 and 20 query objects.",
        )
    check_generic_sql = datasource_type is None or _is_sql_datasource(datasource_type)

    def _walk(node: Any, *, top_level: bool = False) -> None:
        if isinstance(node, list):
            for elem in node:
                _walk(elem)
            return
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            if not isinstance(key, str):
                _walk(value)
                continue
            lowered_key = key.lower()
            if lowered_key == "method" and value is not None:
                if not isinstance(value, str) or value.strip().upper() not in {"", "GET"}:
                    raise ToolError(
                        "FORBIDDEN",
                        f"HTTP method '{str(value).upper()}' is not permitted.",
                        "This server only allows read-only GET requests.",
                    )
            if (
                lowered_key == "type"
                and isinstance(value, str)
                and value.strip().lower() == "graphql"
            ):
                raise ToolError(
                    "FORBIDDEN",
                    "GraphQL datasource queries are not permitted.",
                    "This server only allows read-only GET requests.",
                )
            if isinstance(value, str) and value.strip():
                if lowered_key in _EXPLICIT_SQL_KEYS or (
                    top_level and check_generic_sql and lowered_key in _GENERIC_SQL_KEYS
                ):
                    _validate_readonly_sql(value)
            else:
                _walk(value)

    for item in queries:
        if not isinstance(item, dict):
            raise ToolError(
                "INVALID_INPUT",
                "Invalid datasource query item.",
                "Each query must be a JSON object.",
            )
        _walk(item, top_level=True)


def _schema_hint_for_type(ds_type: str) -> dict[str, Any]:
    lowered = ds_type.lower()
    if lowered in PROMETHEUS_TYPES:
        return {"datasource_type": ds_type, **_DATASOURCE_SCHEMA_HINTS["prometheus"]}
    for key, hint in _DATASOURCE_SCHEMA_HINTS.items():
        types = hint.get("types", [])
        if lowered == key or lowered in types or any(part in lowered for part in (key, *types)):
            return {"datasource_type": ds_type, **{k: v for k, v in hint.items() if k != "types"}}
    return {
        "datasource_type": ds_type,
        "fields": ["refId", "query", "expr", "rawSql"],
        "example": {"refId": "A", "query": "..."},
        "note": (
            "Inspect an existing dashboard panel via "
            "grafana_get_dashboard(mode='panels', query_only=true) for exact target keys."
        ),
    }


def _paginate(items: list[Any], page: int, limit: int) -> dict[str, Any]:
    if not 1 <= page or not 1 <= limit <= 200:
        raise ToolError(
            "INVALID_INPUT", "Invalid pagination.", "Use page >= 1 and limit from 1 through 200."
        )
    start = (page - 1) * limit
    return {
        "items": items[start : start + limit],
        "page": page,
        "limit": limit,
        "has_more": len(items) > start + limit,
    }


def _query_meta(
    result: Any,
    begin: datetime,
    finish: datetime,
    step: int | None,
    *,
    query_type: str,
    elapsed_ms: int,
    source_series_count: int | None = None,
    returned_series_count: int | None = None,
) -> dict[str, Any]:
    data = result.get("data", {}) if isinstance(result, dict) else {}
    series_count, point_count = _prometheus_counts(result)
    source_count = series_count if source_series_count is None else source_series_count
    returned_count = series_count if returned_series_count is None else returned_series_count
    meta = {
        "start": begin.isoformat(),
        "end": finish.isoformat(),
        "step_seconds": step,
        "query_type": query_type,
        "result_type": data.get("resultType") if isinstance(data, dict) else None,
        "series_count": returned_count,
        "source_series_count": source_count,
        "returned_series_count": returned_count,
        "dropped_series_count": max(0, source_count - returned_count),
        "truncated": source_count > returned_count,
        "point_count": point_count,
        "warnings": result.get("warnings", []) if isinstance(result, dict) else [],
        "elapsed_ms": elapsed_ms,
    }
    if isinstance(result, dict):
        cache_status = result.get("cache_status", result.get("cacheStatus"))
        if cache_status is not None:
            meta["cache_status"] = cache_status
    if source_count == 0 and returned_count == 0:
        meta["hints"] = [
            "No series matched; verify metric/label names via metadata tools or widen time range."
        ]
    return meta


def _prometheus_counts(result: Any) -> tuple[int, int]:
    data = result.get("data", {}) if isinstance(result, dict) else {}
    values = data.get("result", []) if isinstance(data, dict) else []
    if not isinstance(values, list):
        return 0, 0
    points = 0
    for item in values:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("values"), list):
            points += len(item["values"])
        elif isinstance(item.get("value"), list):
            points += 1
    return len(values), points


def _raw_samples(series: dict[str, Any]) -> list[Any]:
    samples = series.get("values") or ([series["value"]] if "value" in series else [])
    return [sample[1] for sample in samples if isinstance(sample, list) and len(sample) > 1]


def _numeric_samples(series: dict[str, Any]) -> list[float]:
    return [
        number for value in _raw_samples(series) if (number := _finite_number(value)) is not None
    ]


def _finite_number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _series_state(series: dict[str, Any] | None) -> str:
    if series is None:
        return "missing"
    raw = _raw_samples(series)
    if not raw:
        return "missing"
    numeric = [number for value in raw if (number := _finite_number(value)) is not None]
    if not numeric:
        return "non_finite"
    return "zero" if all(number == 0 for number in numeric) else "value"


def _latest_sample(series: dict[str, Any] | None) -> float | None:
    if series is None:
        return None
    numeric = _numeric_samples(series)
    return numeric[-1] if numeric else None


def _bound_prometheus_result(result: Any, max_series: int) -> tuple[Any, int, int]:
    data = result.get("data", {}) if isinstance(result, dict) else {}
    if not isinstance(data, dict) or not isinstance(data.get("result"), list):
        return result, 0, 0
    values = data["result"]
    bounded = {**result, "data": {**data, "result": values[:max_series]}}
    return bounded, len(values), min(len(values), max_series)


def _reduce_prometheus(result: Any, reduction: str) -> Any:
    if reduction == "raw":
        return result
    if reduction not in {"min", "max", "avg", "sum", "first", "last"}:
        raise ToolError(
            "INVALID_INPUT",
            "Invalid Prometheus result mode.",
            "Use raw, min, max, avg, sum, first, or last.",
        )
    data = result.get("data", {}) if isinstance(result, dict) else {}
    values = data.get("result", []) if isinstance(data, dict) else []
    reduced: list[dict[str, Any]] = []
    for series in values:
        if not isinstance(series, dict):
            continue
        try:
            numeric = _numeric_samples(series)
        except (TypeError, ValueError):
            numeric = []
        state = _series_state(series)
        if not numeric:
            reduced.append(
                {
                    "metric": series.get("metric", {}),
                    "value": None,
                    "samples": 0,
                    "state": state,
                }
            )
            continue
        calculation = {
            "min": min(numeric),
            "max": max(numeric),
            "avg": sum(numeric) / len(numeric),
            "sum": sum(numeric),
            "first": numeric[0],
            "last": numeric[-1],
        }[reduction]
        reduced.append(
            {
                "metric": series.get("metric", {}),
                "value": calculation,
                "samples": len(numeric),
                "state": state,
            }
        )
    return {"data": reduced, "reduction": reduction}


def _compact_prometheus(result: Any) -> dict[str, Any]:
    data = result.get("data", {}) if isinstance(result, dict) else {}
    values = data.get("result", []) if isinstance(data, dict) else []
    return {
        "result_type": data.get("resultType") if isinstance(data, dict) else None,
        "data": [
            {
                "metric": item.get("metric", {}),
                "value": _latest_sample(item),
                "state": _series_state(item),
            }
            for item in values
            if isinstance(item, dict)
        ],
    }


def _histogram_quantile(
    buckets: list[tuple[float, str, float]], total: float, quantile: float
) -> float | None:
    """Linear-interpolation histogram_quantile, matching PromQL's classic-bucket approximation."""
    if total <= 0 or not buckets:
        return None
    # Enforce monotonic cumulative counts (matching PromQL ensureMonotonic on counter resets).
    running_max = 0.0
    repaired: list[tuple[float, str, float]] = []
    for numeric_le, raw_le, cumulative_count in buckets:
        running_max = max(running_max, cumulative_count)
        repaired.append((numeric_le, raw_le, running_max))
    effective_total = max(total, running_max)
    if effective_total <= 0:
        return None
    rank = quantile * effective_total
    lower_bound = 0.0
    lower_count = 0.0
    for numeric_le, _, cumulative_count in repaired:
        if cumulative_count >= rank:
            if math.isinf(numeric_le):
                return lower_bound
            if cumulative_count <= lower_count:
                return numeric_le
            fraction = (rank - lower_count) / (cumulative_count - lower_count)
            return lower_bound + fraction * (numeric_le - lower_bound)
        lower_bound = numeric_le
        lower_count = cumulative_count
    return None


def _histogram_analysis(
    result: Any, boundary: float | None, quantiles: list[float] | None = None
) -> dict[str, Any]:
    data = result.get("data", {}) if isinstance(result, dict) else {}
    values = data.get("result", []) if isinstance(data, dict) else []
    groups: dict[tuple[tuple[str, Any], ...], list[tuple[float, str, float]]] = defaultdict(list)
    for item in values if isinstance(values, list) else []:
        if not isinstance(item, dict):
            continue
        labels = item.get("metric")
        if not isinstance(labels, dict) or "le" not in labels:
            continue
        value = _latest_sample(item)
        if value is None:
            continue
        raw_le = str(labels["le"])
        try:
            numeric_le = math.inf if raw_le in {"+Inf", "Inf"} else float(raw_le)
        except ValueError:
            continue
        metric = tuple(sorted((key, label) for key, label in labels.items() if key != "le"))
        groups[metric].append((numeric_le, raw_le, value))
    output: list[dict[str, Any]] = []
    for metric, raw_buckets in groups.items():
        buckets = sorted(raw_buckets, key=lambda item: item[0])
        values_only = [item[2] for item in buckets]
        total = next((item[2] for item in buckets if math.isinf(item[0])), None)
        row: dict[str, Any] = {
            "metric": dict(metric),
            "buckets": [{"le": item[1], "value": item[2]} for item in buckets],
            "has_positive_infinity": total is not None,
            "monotonic": all(
                left <= right for left, right in zip(values_only, values_only[1:], strict=False)
            ),
            "total": total,
        }
        if boundary is not None:
            boundary_value = next(
                (item[2] for item in buckets if math.isclose(item[0], boundary)), None
            )
            row.update({"boundary": boundary, "boundary_value": boundary_value})
            if boundary_value is not None and total is not None and total > 0:
                row["boundary_share_percent"] = boundary_value / total * 100
        if quantiles:
            row["quantiles"] = {
                f"p{quantile * 100:g}": _histogram_quantile(buckets, total, quantile)
                if total is not None
                else None
                for quantile in quantiles
            }
        output.append(row)
    return {"data": output, "reduction": "histogram"}


def _metric_key(series: dict[str, Any]) -> tuple[tuple[str, Any], ...]:
    metric = series.get("metric", {})
    return tuple(sorted(metric.items())) if isinstance(metric, dict) else ()


def _compare_prometheus(current: Any, prior: Any) -> dict[str, Any]:
    def indexed(result: Any) -> dict[tuple[tuple[str, Any], ...], dict[str, Any]]:
        data = result.get("data", {}) if isinstance(result, dict) else {}
        values = data.get("result", []) if isinstance(data, dict) else []
        return (
            {_metric_key(item): item for item in values if isinstance(item, dict)}
            if isinstance(values, list)
            else {}
        )

    current_series, prior_series = indexed(current), indexed(prior)
    rows: list[dict[str, Any]] = []
    for key in sorted(set(current_series) | set(prior_series)):
        current_item, prior_item = current_series.get(key), prior_series.get(key)
        current_value, prior_value = _latest_sample(current_item), _latest_sample(prior_item)
        row: dict[str, Any] = {
            "metric": dict(key),
            "current": current_value,
            "prior": prior_value,
            "current_state": _series_state(current_item),
            "prior_state": _series_state(prior_item),
        }
        if current_value is not None and prior_value is not None:
            row["absolute_change"] = current_value - prior_value
            if prior_value != 0:
                row["percent_change"] = (current_value - prior_value) / abs(prior_value) * 100
        rows.append(row)
    return {"data": rows, "reduction": "compare"}


def _bounded_comparison(current: Any, prior: Any, max_series: int) -> tuple[dict[str, Any], int]:
    comparison = _compare_prometheus(current, prior)
    rows = comparison["data"]
    comparison["data"] = rows[:max_series]
    return comparison, len(rows)


def _prometheus_analysis(
    result: Any,
    mode: str,
    topk_limit: int,
    histogram_boundary: float | None = None,
    histogram_quantiles: list[float] | None = None,
) -> Any:
    if mode == "compact":
        return _compact_prometheus(result)
    if mode in {"raw", "min", "max", "avg", "sum", "first", "last"}:
        return _reduce_prometheus(result, mode)
    if mode not in {"summary", "change", "histogram", "topk_series"}:
        raise ToolError(
            "INVALID_INPUT",
            "Invalid Prometheus result mode.",
            "Use raw, reductions, summary, change, compare, histogram, or topk_series.",
        )
    if not 1 <= topk_limit <= 100:
        raise ToolError("INVALID_INPUT", "Invalid topk_limit.", "Use 1 through 100.")
    data = result.get("data", {}) if isinstance(result, dict) else {}
    values = data.get("result", []) if isinstance(data, dict) else []
    series = [item for item in values if isinstance(item, dict)] if isinstance(values, list) else []
    if mode == "histogram":
        return _histogram_analysis(result, histogram_boundary, histogram_quantiles)
    analyzed: list[dict[str, Any]] = []
    for item in series:
        try:
            samples = _numeric_samples(item)
        except (TypeError, ValueError):
            samples = []
        if not samples:
            analyzed.append(
                {
                    "metric": item.get("metric", {}),
                    "samples": 0,
                    "state": _series_state(item),
                }
            )
            continue
        first, last = samples[0], samples[-1]
        row: dict[str, Any] = {
            "metric": item.get("metric", {}),
            "samples": len(samples),
            "state": _series_state(item),
        }
        if mode == "summary":
            row.update(
                {
                    "min": min(samples),
                    "max": max(samples),
                    "avg": sum(samples) / len(samples),
                    "first": first,
                    "last": last,
                }
            )
        else:
            row.update({"first": first, "last": last, "change": last - first})
            if first != 0:
                row["percent_change"] = (last - first) / abs(first) * 100
        analyzed.append(row)
    if mode == "topk_series":
        ranked = [item for item in analyzed if "last" in item]
        unranked = [item for item in analyzed if "last" not in item]
        ranked.sort(key=lambda item: cast(float, item["last"]), reverse=True)
        return {
            "data": ranked[:topk_limit],
            "unranked": unranked,
            "ranked_series_count": len(ranked),
            "returned_series_count": min(len(ranked), topk_limit),
            "truncated": len(ranked) > topk_limit,
            "reduction": mode,
        }
    return {"data": analyzed, "reduction": mode}


def _unquote_logfmt(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'"}:
        quote_ch = raw[0]
        return raw[1:-1].replace(f"\\{quote_ch}", quote_ch).replace("\\\\", "\\")
    return raw


def _loki_sample(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, dict) else value
    except json.JSONDecodeError:
        pairs = _LOGFMT_PAIR_RE.findall(value)
        return {k: _unquote_logfmt(v) for k, v in pairs} if pairs else value


def _loki_analysis(
    result: Any,
    mode: str,
    begin: datetime,
    finish: datetime,
    group_by_labels: list[str] | None,
    *,
    limit: int | None = None,
) -> Any:
    data = result.get("data", {}) if isinstance(result, dict) else {}
    result_type = data.get("resultType") if isinstance(data, dict) else None
    streams = data.get("result", []) if isinstance(data, dict) else []
    streams = (
        [item for item in streams if isinstance(item, dict)] if isinstance(streams, list) else []
    )
    is_metric = result_type in {"matrix", "vector"} or any(
        "metric" in item and "stream" not in item for item in streams
    )
    if is_metric:
        series_count, point_count = _prometheus_counts(result)
        if mode == "raw":
            return result
        if mode == "count":
            return {
                "result_type": result_type,
                "series_count": series_count,
                "point_count": point_count,
                "stream_count": series_count,
                "line_count": point_count,
            }
        if mode in {"sample", "rate"}:
            return _prometheus_analysis(result, "summary", 10)
        if mode == "top_streams":
            return _prometheus_analysis(result, "topk_series", 100)
        if mode == "count_by_labels":
            totals: dict[tuple[tuple[str, Any], ...], float] = defaultdict(float)
            for item in streams:
                labels = item.get("metric", {})
                if not isinstance(labels, dict):
                    continue
                selected = (
                    {key: labels.get(key) for key in group_by_labels} if group_by_labels else labels
                )
                totals[tuple(sorted(selected.items()))] += sum(_numeric_samples(item))
            return {
                "result_type": result_type,
                "groups": [
                    {"labels": dict(labels), "value": total}
                    for labels, total in sorted(
                        totals.items(), key=lambda item: item[1], reverse=True
                    )[:100]
                ],
            }
        if mode == "sample_errors":
            return {"samples": [], "truncated": False, "result_type": result_type}
    line_count = sum(len(item.get("values", [])) for item in streams)
    limit_reached = limit is not None and line_count >= limit
    if mode == "raw":
        return result
    if mode == "count":
        out: dict[str, Any] = {"stream_count": len(streams), "line_count": line_count}
        if limit is not None:
            out["limit_reached"] = limit_reached
            if limit_reached:
                out["warning"] = (
                    "Line count reached Loki query limit; use LogQL count_over_time() "
                    "for exact server-side totals."
                )
        return out
    if mode == "sample":
        sampled = streams[:10]
        label_dicts = [
            stream.get("stream", {}) if isinstance(stream.get("stream"), dict) else {}
            for stream in sampled
        ]
        common_labels: dict[str, Any] = {}
        if len(label_dicts) > 1:
            first = label_dicts[0]
            common_labels = {
                k: v for k, v in first.items() if all(d.get(k) == v for d in label_dicts[1:])
            }
        stream_rows = [
            {
                "stream": (
                    {k: v for k, v in labels.items() if k not in common_labels}
                    if common_labels
                    else labels
                ),
                "values": [
                    [item[0], _loki_sample(item[1])]
                    for item in stream.get("values", [])[:10]
                    if isinstance(item, list) and len(item) == 2
                ],
            }
            for stream, labels in zip(sampled, label_dicts, strict=True)
        ]
        return {
            **({"common_labels": common_labels} if common_labels else {}),
            "streams": stream_rows,
        }
    if mode == "top_streams":
        ranked = sorted(streams, key=lambda stream: len(stream.get("values", [])), reverse=True)
        return {
            "streams": [
                {"stream": stream.get("stream", {}), "line_count": len(stream.get("values", []))}
                for stream in ranked[:100]
            ]
        }
    if mode == "count_by_labels":
        counts: dict[tuple[tuple[str, Any], ...], int] = defaultdict(int)
        for stream in streams:
            labels = stream.get("stream", {})
            if not isinstance(labels, dict):
                continue
            selected = (
                {key: labels.get(key) for key in group_by_labels} if group_by_labels else labels
            )
            counts[tuple(sorted(selected.items()))] += len(stream.get("values", []))
        return {
            "groups": [
                {"labels": dict(labels), "line_count": count}
                for labels, count in sorted(counts.items(), key=lambda item: item[1], reverse=True)[
                    :100
                ]
            ]
        }
    if mode == "sample_errors":
        errors: list[dict[str, Any]] = []
        for stream in streams:
            for item in stream.get("values", []):
                if (
                    isinstance(item, list)
                    and len(item) == 2
                    and isinstance(item[1], str)
                    and re.search(r"\b(error|fatal|exception|panic)\b", item[1], re.IGNORECASE)
                ):
                    errors.append(
                        {
                            "stream": stream.get("stream", {}),
                            "value": [item[0], _loki_sample(item[1])],
                        }
                    )
                    if len(errors) == 100:
                        return {"samples": errors, "truncated": True}
        return {"samples": errors, "truncated": False}
    if mode == "rate":
        seconds = (finish - begin).total_seconds()
        rate_out: dict[str, Any] = {
            "line_count": line_count,
            "seconds": seconds,
            "lines_per_second": line_count / seconds if seconds > 0 else 0.0,
        }
        if limit is not None:
            rate_out["limit_reached"] = limit_reached
            if limit_reached:
                rate_out["warning"] = (
                    "Line count reached Loki query limit; use LogQL rate() "
                    "for exact server-side rates."
                )
        return rate_out
    raise ToolError(
        "INVALID_INPUT",
        "Invalid Loki result mode.",
        "Use raw, count, sample, top_streams, count_by_labels, sample_errors, or rate.",
    )


def _automatic_step(begin: datetime, finish: datetime, max_points: int) -> int:
    if max_points < 1:
        raise ToolError("INVALID_INPUT", "Invalid Prometheus query limits.", "Use positive limits.")
    span = (finish - begin).total_seconds()
    return max(1, math.floor(span) + 1 if max_points == 1 else math.ceil(span / (max_points - 1)))


_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_VARIABLE_RE = re.compile(r"\$\{([^}]+)\}|\[\[([^\]]+)\]\]|\$([A-Za-z_][A-Za-z0-9_]*)")
_LABEL_VALUES_RE = re.compile(
    r"^\s*label_values\(\s*(?:(.+?)\s*,\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*$",
    re.DOTALL,
)
_PROMETHEUS_POST_ENDPOINTS = frozenset(
    {"/api/v1/query", "/api/v1/query_range", "/api/v1/series", "/api/v1/labels"}
)


def _jsonpath_tokens(path: str) -> list[tuple[str, str | int | None]]:
    if not path.startswith("$") or path == "$":
        raise ToolError(
            "INVALID_INPUT",
            "JSONPath is not permitted.",
            "Use a bounded path such as $.panels[0].title.",
        )
    tokens: list[tuple[str, str | int | None]] = []
    index = 1
    while index < len(path):
        if path[index] == ".":
            match = _FIELD_RE.match(path, index + 1)
            if not match:
                break
            tokens.append(("field", match.group()))
            index = match.end()
        elif path[index] == "[":
            end = path.find("]", index + 1)
            if end == -1:
                break
            content = path[index + 1 : end]
            if content == "*":
                tokens.append(("wildcard", None))
            elif content.isdigit():
                tokens.append(("index", int(content)))
            elif len(content) >= 2 and content[0] in {"'", '"'} and content[-1] == content[0]:
                key = content[1:-1]
                if "\\" in key or not key:
                    break
                tokens.append(("field", key))
            else:
                break
            index = end + 1
        else:
            break
        if len(tokens) > 32:
            break
    if index != len(path):
        raise ToolError(
            "INVALID_INPUT",
            "JSONPath is not permitted.",
            "Use fields, numeric indexes, wildcards, or quoted keys only.",
        )
    return tokens


def _jsonpath_value(dashboard: dict[str, Any], path: str) -> Any:
    values: list[Any] = [dashboard]
    has_wildcard = False
    for kind, value in _jsonpath_tokens(path):
        selected: list[Any] = []
        for current in values:
            if kind == "field" and isinstance(current, dict) and value in current:
                selected.append(current[cast(str, value)])
            elif kind == "index" and isinstance(current, list) and cast(int, value) < len(current):
                selected.append(current[cast(int, value)])
            elif kind == "wildcard":
                has_wildcard = True
                if isinstance(current, list):
                    selected.extend(current)
                elif isinstance(current, dict):
                    selected.extend(current.values())
        values = selected
        if not values:
            raise ToolError(
                "NOT_FOUND",
                "Dashboard property was not found.",
                "Use an existing property path.",
            )
    return values if has_wildcard else values[0]


def _dashboard_variable_entries(dashboard: dict[str, Any]) -> list[dict[str, Any]]:
    templating = dashboard.get("templating")
    entries = templating.get("list") if isinstance(templating, dict) else None
    if isinstance(entries, list):
        return [entry for entry in entries if isinstance(entry, dict)]
    v2_vars = dashboard.get("variables")
    if isinstance(v2_vars, list):
        return [entry for entry in v2_vars if isinstance(entry, dict)]
    if isinstance(v2_vars, dict):
        result: list[dict[str, Any]] = []
        for name, spec in v2_vars.items():
            if isinstance(spec, dict):
                raw_inner = spec.get("spec")
                inner = raw_inner if isinstance(raw_inner, dict) else spec
                result.append({"name": inner.get("name", name), **inner})
        return result
    return []


def _variable_names(dashboard: dict[str, Any]) -> set[str]:
    return {
        entry["name"]
        for entry in _dashboard_variable_entries(dashboard)
        if isinstance(entry.get("name"), str)
    }


def _variable_defaults(dashboard: dict[str, Any]) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    for entry in _dashboard_variable_entries(dashboard):
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        current = entry.get("current")
        val: Any = None
        if isinstance(current, dict):
            val = current.get("value")
        elif current is not None:
            val = current
        is_all = val in ("$__all", ["$__all"])
        if is_all and isinstance(entry.get("allValue"), str) and entry["allValue"]:
            defaults[name] = entry["allValue"]
            continue
        if val in (None, "", "$__all", ["$__all"]):
            options = entry.get("options")
            if isinstance(options, list):
                opt_vals = [
                    opt.get("value")
                    for opt in options
                    if isinstance(opt, dict) and opt.get("value") not in (None, "", "$__all")
                ]
                if opt_vals:
                    val = opt_vals if is_all and len(opt_vals) > 1 else opt_vals[0]
            if (
                val in (None, "")
                and isinstance(entry.get("query"), str)
                and entry.get("type")
                in {
                    "constant",
                    "textbox",
                }
            ):
                val = entry["query"]
        if val in ("$__all", ["$__all"]):
            defaults[name] = ".*"
        elif val not in (None, ""):
            defaults[name] = val
    return defaults


def _escape_grafana_regex(item: str, *, double_backslash: bool = False) -> str:
    if item == ".*":
        return item
    escaped = _REGEX_META_RE.sub(r"\\\1", item)
    if double_backslash:
        escaped = escaped.replace("\\", "\\\\").replace('"', '\\"')
    return escaped


def _enclosing_quote_context(text: str, pos: int) -> tuple[str | None, int | None]:
    quote_char: str | None = None
    quote_start: int | None = None
    i = 0
    while i < pos:
        ch = text[i]
        if quote_char is None:
            if ch in {'"', "'", "`"}:
                quote_char = ch
                quote_start = i
        elif quote_char == "`":
            if ch == "`":
                quote_char = None
                quote_start = None
        else:
            if ch == "\\":
                i += 2
                continue
            if ch == quote_char:
                quote_char = None
                quote_start = None
        i += 1
    return quote_char, quote_start


def _format_variable_items(
    items: list[str], fmt: str, in_regex: bool, *, double_backslash: bool = False
) -> str:
    if fmt == "raw":
        return ",".join(items)
    if fmt == "json":
        return json.dumps(items if len(items) > 1 else items[0])
    if fmt == "csv":
        return ",".join(items)
    if fmt == "singlequote":
        return ",".join("'" + item.replace("'", "\\'") + "'" for item in items)
    if fmt == "doublequote":
        return ",".join('"' + item.replace('"', '\\"') + '"' for item in items)
    if fmt == "sqlstring":
        return ",".join("'" + item.replace("'", "''") + "'" for item in items)
    if fmt == "percentencode":
        return quote(",".join(items), safe="")
    if fmt == "pipe":
        return "|".join(items)
    if fmt == "regex":
        escaped = [_escape_grafana_regex(item, double_backslash=double_backslash) for item in items]
        joined = "|".join(escaped)
        return f"({joined})" if len(escaped) > 1 else joined
    if fmt == "glob":
        return "{" + ",".join(items) + "}" if len(items) > 1 else items[0]
    if fmt == "text":
        return " + ".join(items)
    if len(items) == 1:
        return items[0]
    if in_regex:
        escaped = [_escape_grafana_regex(item, double_backslash=double_backslash) for item in items]
        return f"({'|'.join(escaped)})"
    return ",".join(items)


def _substitute_variables(text: str, values: dict[str, Any]) -> str:
    def replace(match: re.Match[str]) -> str:
        raw = next(group for group in match.groups() if group is not None)
        name = raw.split(":", 1)[0]
        fmt = raw.split(":", 1)[1].lower() if ":" in raw else ""
        if name not in values:
            return match.group(0)
        val = values[name]
        if val in ("$__all", ["$__all"]):
            return ".*"
        quote_char, quote_start = _enclosing_quote_context(text, match.start())
        double_backslash = quote_char == '"'
        if quote_start is not None:
            before_quote = text[max(0, quote_start - 16) : quote_start].rstrip()
            in_regex = before_quote.endswith("=~") or before_quote.endswith("!~")
        else:
            in_regex = bool(
                _REGEX_CONTEXT_RE.search(text[max(0, match.start() - 16) : match.start()])
            )
        if isinstance(val, list):
            items = [str(item) for item in val if item not in (None, "$__all")]
            if not items:
                return ".*"
            return _format_variable_items(items, fmt, in_regex, double_backslash=double_backslash)
        single = str(val)
        return (
            _format_variable_items([single], fmt, in_regex, double_backslash=double_backslash)
            if fmt
            else single
        )

    return _VARIABLE_RE.sub(replace, text)


def _substitute_structure(value: Any, variables: dict[str, Any]) -> Any:
    if isinstance(value, str):
        return _substitute_variables(value, variables)
    if isinstance(value, list):
        return [_substitute_structure(item, variables) for item in value]
    if isinstance(value, dict):
        return {k: _substitute_structure(v, variables) for k, v in value.items()}
    return value


def _referenced_variables(value: Any, names: set[str]) -> list[str]:
    found: set[str] = set()

    def visit(item: Any) -> None:
        if isinstance(item, dict):
            for child in item.values():
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)
        elif isinstance(item, str):
            for match in _VARIABLE_RE.finditer(item):
                raw = next(group for group in match.groups() if group is not None)
                name = raw.split(":", 1)[0]
                if name in names:
                    found.add(name)

    visit(value)
    return sorted(found)


def _v2_elements_to_panels(elements: dict[str, Any]) -> list[dict[str, Any]]:
    converted: list[dict[str, Any]] = []
    for index, (key, element) in enumerate(elements.items(), start=1):
        if not isinstance(element, dict):
            continue
        raw_spec = element.get("spec")
        spec = raw_spec if isinstance(raw_spec, dict) else element
        raw_id = spec.get("id", index)
        panel_id = raw_id if isinstance(raw_id, int) and raw_id >= 1 else index
        raw_viz = spec.get("vizConfig")
        viz = raw_viz if isinstance(raw_viz, dict) else {}
        raw_data = spec.get("data")
        data_spec = raw_data if isinstance(raw_data, dict) else {}
        raw_data_inner = data_spec.get("spec")
        queries = (
            raw_data_inner.get("queries")
            if isinstance(raw_data_inner, dict)
            else spec.get("queries", spec.get("targets", []))
        )
        targets: list[dict[str, Any]] = []
        for q in queries if isinstance(queries, list) else []:
            if not isinstance(q, dict):
                continue
            raw_q_spec = q.get("spec")
            q_spec = raw_q_spec if isinstance(raw_q_spec, dict) else q
            raw_inner = q_spec.get("query")
            inner = raw_inner if isinstance(raw_inner, dict) else q_spec
            raw_inner_spec = inner.get("spec")
            inner_spec = raw_inner_spec if isinstance(raw_inner_spec, dict) else inner
            targets.append(inner_spec)
        raw_viz_spec = viz.get("spec")
        converted.append(
            {
                "id": panel_id,
                "key": key,
                "title": spec.get("title", key),
                "type": viz.get("kind") or spec.get("type") or element.get("kind", "panel"),
                "description": spec.get("description"),
                "datasource": spec.get("datasource"),
                "targets": targets,
                "transformations": data_spec.get("transformations", spec.get("transformations")),
                "fieldConfig": raw_viz_spec.get("fieldConfig")
                if isinstance(raw_viz_spec, dict)
                else spec.get("fieldConfig"),
            }
        )
    return converted


def _compact_query_targets(
    targets: Any, panel_datasource: Any = None
) -> list[dict[str, Any]] | Any:
    if not isinstance(targets, list):
        return targets
    compacted: list[dict[str, Any]] = []
    for target in targets:
        if not isinstance(target, dict):
            continue
        item: dict[str, Any] = {}
        for key, val in target.items():
            if key in {"editorMode", "exemplar"}:
                continue
            if key == "hide" and val is False:
                continue
            if key == "interval" and val == "":
                continue
            if key == "range" and val is True:
                continue
            if key == "datasource" and val == panel_datasource:
                continue
            item[key] = val
        compacted.append(item)
    return compacted


def _dashboard_panels(
    dashboard: dict[str, Any],
    panel_ids: list[int] | None = None,
    query_only: bool = False,
    include_field_config: bool = False,
    include_transformations: bool = False,
) -> list[dict[str, Any]]:
    panels: list[dict[str, Any]] = []
    variables = _variable_names(dashboard)
    wanted = set(panel_ids) if panel_ids else None

    def visit(items: Any) -> None:
        if not isinstance(items, list):
            return
        for panel in items:
            if not isinstance(panel, dict):
                continue
            if wanted is None or panel.get("id") in wanted:
                if (
                    query_only
                    and wanted is None
                    and panel.get("type") == "row"
                    and not panel.get("targets")
                ):
                    visit(panel.get("panels"))
                    continue
                keys = ["id", "title", "type", "datasource", "targets"]
                if not query_only:
                    keys.append("description")
                item = {key: panel.get(key) for key in keys}
                if query_only:
                    item["targets"] = _compact_query_targets(
                        panel.get("targets"), panel.get("datasource")
                    )
                if isinstance(panel.get("interval"), str) and panel["interval"].strip():
                    item["interval"] = panel["interval"].strip()
                if include_transformations:
                    item["transformations"] = panel.get("transformations")
                if include_field_config:
                    item["fieldConfig"] = panel.get("fieldConfig")
                item["variables"] = _referenced_variables(panel, variables)
                panels.append(item)
            visit(panel.get("panels"))

    raw_panels = dashboard.get("panels")
    if isinstance(raw_panels, list) and raw_panels:
        visit(raw_panels)
    elif isinstance(dashboard.get("elements"), dict):
        visit(_v2_elements_to_panels(dashboard["elements"]))
    return panels


def _unwrap_dashboard_envelope(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_dash = data.get("dashboard")
    if isinstance(raw_dash, dict):
        raw_meta = data.get("meta")
        return raw_dash, raw_meta if isinstance(raw_meta, dict) else {}
    raw_spec = data.get("spec")
    if isinstance(raw_spec, dict):
        raw_metadata = data.get("metadata")
        return raw_spec, raw_metadata if isinstance(raw_metadata, dict) else {}
    raise ToolError("UPSTREAM_ERROR", "Invalid dashboard response.", "Try again.")


def _dashboard_mode(
    data: dict[str, Any],
    mode: str,
    jsonpath: str | None,
    allow_raw: bool,
    panel_ids: list[int] | None = None,
    query_only: bool = False,
    include_field_config: bool = False,
    include_transformations: bool = False,
) -> Any:
    dashboard, meta = _unwrap_dashboard_envelope(data)
    if mode == "summary":
        discovered = _dashboard_panels(dashboard)
        var_entries = _dashboard_variable_entries(dashboard)
        summary: dict[str, Any] = {
            key: dashboard.get(key)
            for key in ("uid", "title", "tags", "timezone", "schemaVersion", "version")
        }
        summary.update(
            {
                "description": dashboard.get("description"),
                "isV2": isinstance(dashboard.get("elements"), dict),
                "timeRange": dashboard.get("time"),
                "refresh": dashboard.get("refresh"),
                "panelCount": len(discovered),
                "panels": [
                    {
                        "id": p.get("id"),
                        "title": p.get("title"),
                        "type": p.get("type"),
                        "description": p.get("description"),
                        "queryCount": len(p.get("targets") or [])
                        if isinstance(p.get("targets"), list)
                        else 0,
                    }
                    for p in discovered
                ],
                "variables": [
                    {
                        "name": v.get("name"),
                        "type": v.get("type"),
                        "label": v.get("label"),
                        "current": (v.get("current") or {}).get("value")
                        if isinstance(v.get("current"), dict)
                        else v.get("current"),
                    }
                    for v in var_entries
                    if isinstance(v.get("name"), str)
                ],
            }
        )
        if meta:
            summary["meta"] = {
                key: meta.get(key)
                for key in ("folderUid", "folderTitle", "slug", "version", "canSave")
                if key in meta
            }
        return summary
    if mode == "panels":
        return _dashboard_panels(
            dashboard, panel_ids, query_only, include_field_config, include_transformations
        )
    if mode == "property":
        if not jsonpath:
            raise ToolError(
                "INVALID_INPUT",
                "JSONPath is not permitted.",
                "Use a bounded path such as $.panels[0].title.",
            )
        return _jsonpath_value(dashboard, jsonpath)
    if mode == "raw":
        if not allow_raw:
            raise ToolError(
                "FORBIDDEN", "Raw dashboard mode requires explicit opt-in.", "Set allow_raw=true."
            )
        return data
    raise ToolError(
        "INVALID_INPUT",
        "Invalid dashboard mode.",
        "Use summary, panels, versions, property, or raw. "
        "For queries use mode='panels', query_only=true.",
    )


def _contact_point_metadata(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ToolError("UPSTREAM_ERROR", "Invalid contact-point response.", "Try again.")
    fields = ("uid", "name", "type", "disableResolveMessage")
    return [
        {field: item.get(field) for field in fields} for item in value if isinstance(item, dict)
    ]


def _runtime_rules_by_uid(ruler_payload: Any) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    data = ruler_payload.get("data", {}) if isinstance(ruler_payload, dict) else {}
    groups = data.get("groups", []) if isinstance(data, dict) else []
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        for rule in group.get("rules", []) if isinstance(group.get("rules"), list) else []:
            if not isinstance(rule, dict):
                continue
            uid_val = rule.get("uid")
            if isinstance(uid_val, str) and uid_val:
                mapping[uid_val] = {
                    "state": rule.get("state"),
                    "health": rule.get("health"),
                    "lastEvaluation": rule.get("lastEvaluation"),
                    "evaluationTime": rule.get("evaluationTime"),
                    "alerts": rule.get("alerts"),
                }
    return mapping


def _matches_label_selectors(labels: Any, selectors: list[str] | None) -> bool:
    if not selectors:
        return True
    if not isinstance(labels, dict):
        return False
    for selector in selectors:
        match = _LABEL_SELECTOR_RE.match(selector)
        if not match:
            key = selector.strip()
            if key not in labels:
                return False
            continue
        key, op, raw_val = match.groups()
        expected = raw_val.strip().strip("\"'")
        actual = "" if labels.get(key) is None else str(labels.get(key))
        if op == "=":
            if key not in labels or actual != expected:
                return False
        elif op == "!=":
            if key in labels and actual == expected:
                return False
        elif op in {"=~", "!~"}:
            try:
                matched = re.fullmatch(expected, actual) is not None
            except re.error as err:
                raise ToolError(
                    "INVALID_INPUT",
                    f"Invalid regex in label selector {selector!r}.",
                    "Use a valid regular expression.",
                ) from err
            if (op == "=~" and not matched) or (op == "!~" and matched):
                return False
    return True


def create_server(
    enable_tempo: bool = True,
    client: GrafanaClient | None = None,
    *,
    enabled_tools: Iterable[str] | None = None,
    disabled_tools: Iterable[str] | None = None,
    host: str = "127.0.0.1",
    port: int = 8000,
) -> FastMCP:
    active_tools = _resolve_enabled_tools(enable_tempo, enabled_tools, disabled_tools)
    runtime_client = client

    def _client() -> GrafanaClient:
        nonlocal runtime_client
        if runtime_client is None:
            runtime_client = GrafanaClient(load_config())
        return runtime_client

    @asynccontextmanager
    async def lifespan(_: FastMCP) -> AsyncIterator[None]:
        nonlocal runtime_client
        try:
            yield
        finally:
            if client is None and runtime_client is not None:
                owned_client = runtime_client
                runtime_client = None
                await owned_client.close()

    mcp = FastMCP("grafana-lite-mcp", lifespan=lifespan, host=host, port=port)

    def _tool() -> Callable[[_F], _F]:
        def decorator(fn: _F) -> _F:
            if fn.__name__ in active_tools:
                return cast(_F, mcp.tool()(fn))
            return fn

        return decorator

    @_tool()
    async def grafana_health() -> dict[str, Any]:
        """Return Grafana health and elapsed request time."""
        try:
            started = datetime.now(UTC)
            data = await _client().request("GET", "/api/health")
            return {
                "health": data,
                "elapsed_ms": int((datetime.now(UTC) - started).total_seconds() * 1000),
            }
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_current_user(
        include_orgs: bool = False,
        include_permissions: bool = False,
    ) -> dict[str, Any]:
        """Return non-sensitive current-user details."""
        try:
            client = _client()
            value = await client.request("GET", "/api/user")
            if isinstance(value, dict):
                user_info: dict[str, Any] = {
                    "id": value.get("id"),
                    "login": value.get("login"),
                    "name": value.get("name"),
                    "email": value.get("email"),
                    "org_id": value.get("orgId"),
                    "is_admin": value.get("isGrafanaAdmin"),
                }
                extras: list[tuple[str, Any]] = []
                if include_orgs:
                    extras.append(("orgs", client.request("GET", "/api/user/orgs")))
                if include_permissions:
                    extras.append(
                        (
                            "permissions",
                            client.request("GET", "/api/access-control/user/permissions"),
                        )
                    )
                if extras:
                    results = await asyncio.gather(
                        *(coro for _, coro in extras), return_exceptions=True
                    )
                    for (key, _), res in zip(extras, results, strict=True):
                        if key == "orgs":
                            user_info["orgs"] = res if isinstance(res, list) else []
                        elif key == "permissions":
                            user_info["permissions"] = res if isinstance(res, dict) else {}
                return user_info
            return _limited(value)
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_auth_status(
        verify: bool = False, refresh_if_expired: bool = False
    ) -> dict[str, Any]:
        """Return local auth status; verify checks live, refresh_if_expired refreshes if needed."""
        should_verify = verify or refresh_if_expired
        client = _client()
        state = client.auth.local_status()
        if not state.get("authenticated") and refresh_if_expired:
            refreshed, in_progress = await client.try_auto_refresh()
            state = client.auth.local_status()
            state["refreshed"] = refreshed
            if in_progress and not state.get("authenticated"):
                state["refresh_in_progress"] = True
                state["action_required"] = (
                    "Complete SSO/MFA in the opened browser window, then retry."
                )
                return state
        if not should_verify or not state.get("authenticated"):
            return state
        try:
            await client.request("GET", "/api/user", auto_refresh=False)
            return {**state, "session_verified": True, "cookie_expiry_only": False}
        except ToolError as error:
            if refresh_if_expired and error.error_code in {"AUTH_EXPIRED", "AUTH_MISSING"}:
                refreshed, in_progress = await client.try_auto_refresh()
                if refreshed:
                    try:
                        await client.request("GET", "/api/user", auto_refresh=False)
                        state = client.auth.local_status()
                        return {
                            **state,
                            "refreshed": True,
                            "session_verified": True,
                            "cookie_expiry_only": False,
                        }
                    except ToolError as retry_error:
                        return _error(retry_error)
                if in_progress:
                    return {
                        **_error(error),
                        "refresh_in_progress": True,
                        "action_required": (
                            "Complete SSO/MFA in the opened browser window, then retry."
                        ),
                    }
            return _error(error)

    async def _resolve_folder_path_uids(client: GrafanaClient, folder_path: str) -> list[str]:
        parts = [part.strip() for part in folder_path.strip("/").split("/") if part.strip()]
        if not parts:
            return []
        parent_uid: str | None = None
        matched_uid: str | None = None
        for part in parts:
            folders = await client.request(
                "GET",
                "/api/folders",
                query={"parentUid": parent_uid} if parent_uid else None,
            )
            if not isinstance(folders, list):
                return []
            target = next(
                (
                    f
                    for f in folders
                    if isinstance(f, dict) and str(f.get("title", "")).lower() == part.lower()
                ),
                None,
            )
            if not target or not isinstance(target.get("uid"), str):
                return []
            matched_uid = target["uid"]
            parent_uid = matched_uid
        if not matched_uid:
            return []
        collected = [matched_uid]
        queue = [matched_uid]
        # ponytail: cap subtree traversal at 50 folders to bound latency on deep trees.
        while queue and len(collected) < 50:
            current = queue.pop(0)
            try:
                children = await client.request("GET", "/api/folders", query={"parentUid": current})
            except ToolError:
                break
            if not isinstance(children, list):
                continue
            for child in children:
                if isinstance(child, dict) and isinstance(child.get("uid"), str):
                    c_uid = child["uid"]
                    if c_uid not in collected:
                        collected.append(c_uid)
                        queue.append(c_uid)
                        if len(collected) >= 50:
                            break
        return collected

    @_tool()
    async def grafana_search_dashboards(
        query: str = "",
        folder_uids: list[str] | None = None,
        folder_path: str | None = None,
        tag: str | None = None,
        type: DashboardSearchType | None = None,
        starred: bool | None = None,
        limit: int = 50,
        page: int = 1,
    ) -> dict[str, Any]:
        """Search dashboards and folders."""
        try:
            if page < 1 or not 1 <= limit <= 200:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid pagination.",
                    "Use page >= 1 and limit from 1 through 200.",
                )
            if type not in {None, "dash-db", "dash-folder"}:
                raise ToolError(
                    "INVALID_INPUT", "Invalid search type.", "Use dash-db or dash-folder."
                )
            client = _client()
            resolved_folder_uids = list(folder_uids or [])
            if folder_path:
                path_uids = await _resolve_folder_path_uids(client, folder_path)
                if not path_uids:
                    return {"items": [], "page": page, "limit": limit, "has_more": False}
                resolved_folder_uids = list(dict.fromkeys(resolved_folder_uids + path_uids))
            fetch_limit = limit + 1 if page == 1 else limit
            result = await client.request(
                "GET",
                "/api/search",
                query={
                    "query": query,
                    "folderUIDs": resolved_folder_uids,
                    "tag": tag,
                    "type": type,
                    "starred": str(starred).lower() if starred is not None else None,
                    "limit": fetch_limit,
                    "page": page,
                },
            )
            items = result if isinstance(result, list) else []
            if page == 1:
                return {
                    "items": items[:limit],
                    "page": page,
                    "limit": limit,
                    "has_more": len(items) > limit,
                }
            return {
                "items": items[:limit],
                "page": page,
                "limit": limit,
                "has_more": len(items) == limit,
            }
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_get_dashboard(
        dashboard_uid: str,
        mode: DashboardMode = "summary",
        jsonpath: str | None = None,
        allow_raw: bool = False,
        panel_ids: list[int] | None = None,
        query_only: bool = False,
        include_field_config: bool = False,
        include_transformations: bool = False,
        version: int | None = None,
        limit: int = 100,
        page: int = 1,
    ) -> dict[str, Any]:
        """Get dashboard data with compact, paginated panel-query controls."""
        try:
            if panel_ids is not None and (
                not panel_ids or any(panel_id < 1 for panel_id in panel_ids)
            ):
                raise ToolError("INVALID_INPUT", "Invalid panel_ids.", "Use positive panel IDs.")
            checked_uid = valid_uid(dashboard_uid)
            client = _client()
            if mode == "versions":
                versions = await client.request(
                    "GET",
                    f"/api/dashboards/uid/{checked_uid}/versions",
                    query={"limit": min(limit * page + 1, 201)},
                )
                items = (
                    versions.get("versions", [])
                    if isinstance(versions, dict)
                    else (versions if isinstance(versions, list) else [])
                )
                return _paginate(items, page, limit)
            if version is not None:
                if version < 1:
                    raise ToolError("INVALID_INPUT", "Invalid version.", "Use version >= 1.")
                ver_data = await client.request(
                    "GET", f"/api/dashboards/uid/{checked_uid}/versions/{version}"
                )
                if isinstance(ver_data, dict) and isinstance(ver_data.get("data"), dict):
                    result = {
                        "dashboard": ver_data["data"],
                        "meta": {
                            "version": ver_data.get("version", version),
                            "created": ver_data.get("created"),
                            "createdBy": ver_data.get("createdBy"),
                            "message": ver_data.get("message"),
                        },
                    }
                else:
                    result = ver_data
            else:
                result = await client.request("GET", f"/api/dashboards/uid/{checked_uid}")
            output = _dashboard_mode(
                result,
                mode,
                jsonpath,
                allow_raw,
                panel_ids,
                query_only,
                include_field_config,
                include_transformations,
            )
            return _paginate(output, page, limit) if mode == "panels" else _limited(output)
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_list_datasources(
        type: str | None = None,
        name: str | None = None,
        uid: str | None = None,
        check_health: bool = False,
        org_id: int | str | None = None,
        limit: int = 100,
        page: int = 1,
    ) -> dict[str, Any]:
        """List redacted datasource configurations."""
        try:
            client = _client()
            checked_org = normalize_org_id(org_id)
            items = (
                await client.datasources(org_id=checked_org)
                if checked_org is not None
                else await client.datasources()
            )
            type_q = type.lower() if type else None
            name_q = name.lower() if name else None
            selected = [
                item
                for item in items
                if (not uid or item.get("uid") == uid)
                and (not type_q or type_q in str(item.get("type", "")).lower())
                and (not name_q or name_q in str(item.get("name", "")).lower())
            ]
            paginated = _paginate(selected, page, limit)
            if check_health:

                async def _check_one(item: dict[str, Any]) -> dict[str, Any]:
                    ds_uid = item.get("uid")
                    if isinstance(ds_uid, str) and ds_uid:
                        try:
                            req_kwargs: dict[str, Any] = {}
                            if checked_org is not None:
                                req_kwargs["org_id"] = checked_org
                            health = await client.request(
                                "GET",
                                f"/api/datasources/uid/{valid_uid(ds_uid)}/health",
                                **req_kwargs,
                            )
                            return {**item, "health": health}
                        except ToolError as err:
                            return {**item, "health": _error(err)}
                    return item

                head = await asyncio.gather(*(_check_one(item) for item in paginated["items"][:10]))
                paginated["items"] = list(head) + paginated["items"][10:]
            return paginated
        except ToolError as error:
            return _error(error)

    async def query_backend(
        expected: str | tuple[str, ...],
        datasource_uid: str | None,
        datasource_name: str | None,
        endpoint: str,
        query: dict[str, Any],
        *,
        method_override: str | None = None,
        json_body: bool = False,
        headers: dict[str, str] | None = None,
        org_id: str | int | None = None,
    ) -> Any:
        client = _client()
        source = (
            await client.datasource(datasource_uid, datasource_name, expected, org_id=org_id)
            if org_id is not None
            else await client.datasource(datasource_uid, datasource_name, expected)
        )
        json_data = source.get("jsonData")
        uses_post = (
            expected == PROMETHEUS_TYPES
            and endpoint in _PROMETHEUS_POST_ENDPOINTS
            and isinstance(json_data, dict)
            and str(json_data.get("httpMethod", "")).upper() == "POST"
        )
        req_kwargs: dict[str, Any] = {
            "method": method_override or ("POST" if uses_post else "GET"),
        }
        if json_body:
            req_kwargs["json_body"] = True
        if headers:
            req_kwargs["headers"] = headers
        if org_id is not None:
            req_kwargs["org_id"] = org_id
        return await client.datasource_request(
            valid_uid(str(source["uid"])),
            endpoint,
            query,
            **req_kwargs,
        )

    async def query_batch_backend(
        expected: str | tuple[str, ...],
        datasource_uid: str | None,
        datasource_name: str | None,
        requests: list[tuple[str, dict[str, Any]]],
        max_concurrency: int,
    ) -> tuple[str | None, list[Any], int]:
        if not 1 <= max_concurrency <= 8:
            raise ToolError("INVALID_INPUT", "Invalid max_concurrency.", "Use 1 through 8.")
        client = _client()
        base_timeout = float(load_config().timeout_seconds)
        batch_timeout = _batch_timeout_seconds(base_timeout, len(requests), max_concurrency)
        shared_deadline_ms = int(batch_timeout * 1000)
        deadline = monotonic_time.monotonic() + batch_timeout
        try:
            source = await asyncio.wait_for(
                client.datasource(datasource_uid, datasource_name, expected),
                timeout=max(0, min(base_timeout, deadline - monotonic_time.monotonic())),
            )
        except TimeoutError:
            timeout_error = ToolError(
                "TIMEOUT", "Shared query deadline exceeded.", "Narrow queries or retry."
            )
            return None, [timeout_error for _ in requests], shared_deadline_ms
        except ToolError as error:
            return None, [error for _ in requests], shared_deadline_ms
        except Exception as error:
            LOG.warning("Datasource lookup failed (error_type=%s)", type(error).__name__)
            lookup_error = ToolError(
                "UPSTREAM_ERROR", "Datasource lookup failed.", "Retry the query."
            )
            return None, [lookup_error for _ in requests], shared_deadline_ms
        json_data = source.get("jsonData")
        uses_post = (
            expected == PROMETHEUS_TYPES
            and isinstance(json_data, dict)
            and str(json_data.get("httpMethod", "")).upper() == "POST"
        )
        semaphore = asyncio.Semaphore(max_concurrency)

        async def run(endpoint: str, params: dict[str, Any]) -> Any:
            try:
                async with semaphore:
                    req_deadline = min(deadline, monotonic_time.monotonic() + base_timeout)
                    return await client.datasource_request(
                        valid_uid(str(source["uid"])),
                        endpoint,
                        params,
                        method="POST"
                        if (uses_post and endpoint in _PROMETHEUS_POST_ENDPOINTS)
                        else "GET",
                        deadline=req_deadline,
                    )
            except ToolError as error:
                return error
            except Exception as error:
                LOG.warning("Datasource query failed (error_type=%s)", type(error).__name__)
                return ToolError("UPSTREAM_ERROR", "Query request failed.", "Retry the query.")

        tasks = [asyncio.create_task(run(endpoint, params)) for endpoint, params in requests]
        done, pending = await asyncio.wait(
            tasks, timeout=max(0, deadline - monotonic_time.monotonic())
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        return (
            str(source["uid"]),
            [
                (
                    ToolError("UPSTREAM_ERROR", "Query was cancelled.", "Retry the query.")
                    if task.cancelled()
                    else task.result()
                )
                if task in done
                else ToolError(
                    "TIMEOUT", "Shared query deadline exceeded.", "Narrow queries or retry."
                )
                for task in tasks
            ],
            shared_deadline_ms,
        )

    @_tool()
    async def grafana_query_prometheus(
        query: str | None = None,
        queries: list[str] | None = None,
        query_specs: list[PrometheusQuerySpec] | None = None,
        datasource_uid: str | None = None,
        datasource_name: str | None = None,
        start: str | None = None,
        end: str | None = None,
        time: str | None = None,
        step: int | None = None,
        max_series: int = 100,
        max_points: int = 11000,
        result_mode: PrometheusResultMode = "raw",
        topk_limit: int = 10,
        compare_offset: str = "7d",
        histogram_boundary: float | None = None,
        histogram_quantiles: list[float] | None = None,
        max_concurrency: int = 3,
    ) -> dict[str, Any]:
        """Run bounded PromQL queries, named query plans, or prior-window comparisons."""
        try:
            if query_specs is not None and (query is not None or queries is not None):
                raise ToolError(
                    "INVALID_INPUT",
                    "Legacy queries and query_specs cannot be combined.",
                    "Use query/query lists or query_specs, not both.",
                )
            if max_series < 1 or max_points < 1:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid Prometheus query limits.",
                    "Use positive series and point limits.",
                )
            config = load_config()
            anchor = datetime.now(UTC)
            plans: list[dict[str, Any]] = []

            if query_specs is None:
                expressions = ([query] if query is not None else []) + (queries or [])
                if (
                    not expressions
                    or len(expressions) > MAX_LEGACY_QUERIES
                    or any(
                        not isinstance(expression, str) or not expression.strip()
                        for expression in expressions
                    )
                ):
                    raise ToolError(
                        "INVALID_INPUT",
                        "Invalid Prometheus query limits.",
                        f"Use one to {MAX_LEGACY_QUERIES} non-empty legacy queries.",
                    )
                for index, expression in enumerate(dict.fromkeys(expressions), start=1):
                    plans.append(
                        {
                            "id": f"q{index}",
                            "query": expression,
                            "start": start,
                            "end": end,
                            "time": time,
                            "step": step,
                            "max_series": max_series,
                            "max_points": max_points,
                            "result_mode": result_mode,
                            "topk_limit": topk_limit,
                            "compare_offset": compare_offset,
                            "histogram_boundary": histogram_boundary,
                            "histogram_quantiles": histogram_quantiles,
                        }
                    )
            else:
                if not query_specs or len(query_specs) > MAX_QUERY_SPECS:
                    raise ToolError(
                        "INVALID_INPUT",
                        "Invalid Prometheus query plan size.",
                        f"Use one to {MAX_QUERY_SPECS} named query specifications.",
                    )
                allowed = {
                    "id",
                    "query",
                    "start",
                    "end",
                    "time",
                    "step",
                    "max_series",
                    "max_points",
                    "result_mode",
                    "topk_limit",
                    "compare_offset",
                    "histogram_boundary",
                    "histogram_quantiles",
                }
                identifiers: set[str] = set()
                for index, spec in enumerate(query_specs, start=1):
                    if not isinstance(spec, dict) or set(spec) - allowed:
                        raise ToolError(
                            "INVALID_INPUT",
                            "Invalid Prometheus query specification.",
                            "Use only documented query specification fields.",
                        )
                    identifier = spec.get("id", f"q{index}")
                    spec_expression = spec.get("query")
                    if (
                        not isinstance(identifier, str)
                        or not QUERY_ID_RE.fullmatch(identifier)
                        or identifier in identifiers
                        or not isinstance(spec_expression, str)
                        or not spec_expression.strip()
                    ):
                        raise ToolError(
                            "INVALID_INPUT",
                            "Invalid or duplicate Prometheus query ID.",
                            "Use unique IDs with letters, numbers, and safe punctuation.",
                        )
                    identifiers.add(identifier)
                    plans.append(
                        {
                            "id": identifier,
                            "query": spec_expression,
                            "start": spec.get("start", start),
                            "end": spec.get("end", end),
                            "time": spec.get("time", time),
                            "step": spec.get("step", step),
                            "max_series": spec.get("max_series", max_series),
                            "max_points": spec.get("max_points", max_points),
                            "result_mode": spec.get("result_mode", result_mode),
                            "topk_limit": spec.get("topk_limit", topk_limit),
                            "compare_offset": spec.get("compare_offset", compare_offset),
                            "histogram_boundary": spec.get(
                                "histogram_boundary", histogram_boundary
                            ),
                            "histogram_quantiles": spec.get(
                                "histogram_quantiles", histogram_quantiles
                            ),
                        }
                    )

            requests: list[tuple[str, dict[str, Any]]] = []
            for plan in plans:
                plan_max_series = plan["max_series"]
                plan_max_points = plan["max_points"]
                plan_mode = plan["result_mode"]
                plan_topk = plan["topk_limit"]
                plan_histogram_boundary = plan["histogram_boundary"]
                plan_histogram_quantiles = plan["histogram_quantiles"]
                if (
                    not isinstance(plan_max_series, int)
                    or plan_max_series < 1
                    or not isinstance(plan_max_points, int)
                    or plan_max_points < 1
                    or plan_mode not in PROMETHEUS_RESULT_MODES
                    or not isinstance(plan_topk, int)
                    or not 1 <= plan_topk <= 100
                    or (
                        plan_histogram_boundary is not None
                        and (
                            not isinstance(plan_histogram_boundary, int | float)
                            or isinstance(plan_histogram_boundary, bool)
                            or not math.isfinite(plan_histogram_boundary)
                        )
                    )
                    or (
                        plan_histogram_quantiles is not None
                        and (
                            not isinstance(plan_histogram_quantiles, list)
                            or not plan_histogram_quantiles
                            or any(
                                not isinstance(quantile, int | float)
                                or isinstance(quantile, bool)
                                or not 0 <= quantile <= 1
                                for quantile in plan_histogram_quantiles
                            )
                        )
                    )
                ):
                    raise ToolError(
                        "INVALID_INPUT",
                        "Invalid Prometheus query specification limits.",
                        "Use positive limits and a documented result mode.",
                    )
                is_range = plan["start"] is not None or plan["end"] is not None
                if not is_range and plan["step"] is not None:
                    raise ToolError(
                        "INVALID_INPUT",
                        "Step requires a range.",
                        "Provide start or end for a range query.",
                    )
                if is_range:
                    begin, finish = time_range(
                        plan["start"], plan["end"], config.max_lookback_days, anchor=anchor
                    )
                    chosen_step = (
                        plan["step"]
                        if plan["step"] is not None
                        else _automatic_step(begin, finish, plan_max_points)
                    )
                    if (
                        not isinstance(chosen_step, int)
                        or chosen_step < 1
                        or math.floor((finish - begin).total_seconds() / chosen_step) + 1
                        > plan_max_points
                    ):
                        raise ToolError(
                            "INVALID_INPUT",
                            "Step creates too many points.",
                            "Increase step or shorten range.",
                        )
                    endpoint = "/api/v1/query_range"
                    params = {
                        "query": plan["query"],
                        "start": begin.timestamp(),
                        "end": finish.timestamp(),
                        "step": chosen_step,
                    }
                else:
                    finish = parse_time(plan["time"], default=anchor)
                    begin = finish
                    chosen_step, endpoint = None, "/api/v1/query"
                    params = {"query": plan["query"], "time": finish.timestamp()}
                plan.update(
                    {
                        "begin": begin,
                        "finish": finish,
                        "chosen_step": chosen_step,
                        "endpoint": endpoint,
                        "request_index": len(requests),
                    }
                )
                requests.append((endpoint, params))
                if plan_mode == "compare":
                    offset = parse_duration(str(plan["compare_offset"]))
                    prior_begin, prior_finish = begin - offset, finish - offset
                    prior_params = {
                        **params,
                        **(
                            {
                                "start": prior_begin.timestamp(),
                                "end": prior_finish.timestamp(),
                            }
                            if is_range
                            else {"time": prior_finish.timestamp()}
                        ),
                    }
                    plan.update(
                        {
                            "prior_begin": prior_begin,
                            "prior_finish": prior_finish,
                            "prior_request_index": len(requests),
                        }
                    )
                    requests.append((endpoint, prior_params))

            if len(requests) > MAX_QUERY_REQUESTS:
                raise ToolError(
                    "INVALID_INPUT",
                    "Prometheus query plan expands to too many requests.",
                    f"Reduce the plan to at most {MAX_QUERY_REQUESTS} current/prior requests.",
                )

            started = monotonic_time.monotonic()
            resolved_uid, results, shared_deadline_ms = await query_batch_backend(
                PROMETHEUS_TYPES, datasource_uid, datasource_name, requests, max_concurrency
            )
            elapsed_ms = int((monotonic_time.monotonic() - started) * 1000)

            def output(plan: dict[str, Any]) -> dict[str, Any]:
                execution = {
                    "datasource_uid": resolved_uid,
                    "type": "range" if plan["chosen_step"] is not None else "instant",
                    "result_mode": plan["result_mode"],
                    "max_series": plan["max_series"],
                    "max_points": plan["max_points"],
                    "topk_limit": plan["topk_limit"],
                    "histogram_boundary": plan["histogram_boundary"],
                    "histogram_quantiles": plan["histogram_quantiles"],
                    **(
                        {
                            "start": plan["begin"].isoformat(),
                            "end": plan["finish"].isoformat(),
                            "step": plan["chosen_step"],
                        }
                        if plan["chosen_step"] is not None
                        else {"time": plan["finish"].isoformat()}
                    ),
                }
                if plan["result_mode"] == "compare":
                    execution["compare_offset"] = plan["compare_offset"]
                result = results[plan["request_index"]]
                if isinstance(result, ToolError):
                    return {
                        "id": plan["id"],
                        "query": plan["query"],
                        "error": _error(result),
                        "execution": execution,
                    }
                compare_mode = plan["result_mode"] == "compare"
                full_input_mode = plan["result_mode"] in {"compare", "histogram", "topk_series"}
                source_count, _ = _prometheus_counts(result)
                if full_input_mode:
                    bounded_result, returned_count = result, source_count
                else:
                    bounded_result, source_count, returned_count = _bound_prometheus_result(
                        result, plan["max_series"]
                    )
                meta = _query_meta(
                    result if compare_mode else bounded_result,
                    plan["begin"],
                    plan["finish"],
                    plan["chosen_step"],
                    query_type="range" if plan["chosen_step"] is not None else "instant",
                    elapsed_ms=elapsed_ms,
                    source_series_count=source_count,
                    returned_series_count=source_count if compare_mode else returned_count,
                )
                if compare_mode:
                    prior = results[plan["prior_request_index"]]
                    if isinstance(prior, ToolError):
                        return {
                            "id": plan["id"],
                            "query": plan["query"],
                            "data": _compact_prometheus(bounded_result),
                            "meta": meta,
                            "comparison_error": _error(prior),
                            "comparison_phase": "prior",
                            "execution": execution,
                        }
                    prior_source, _ = _prometheus_counts(prior)
                    analyzed, comparison_source = _bounded_comparison(
                        result, prior, plan["max_series"]
                    )
                    comp_returned = min(comparison_source, plan["max_series"])
                    comp_dropped = max(0, comparison_source - plan["max_series"])
                    comp_truncated = comparison_source > plan["max_series"]
                    meta["comparison"] = {
                        "offset": plan["compare_offset"],
                        "prior_start": plan["prior_begin"].isoformat(),
                        "prior_end": plan["prior_finish"].isoformat(),
                        "source_series_count": prior_source,
                        "comparison_series_count": comparison_source,
                        "returned_series_count": comp_returned,
                        "dropped_series_count": comp_dropped,
                        "truncated": comp_truncated,
                    }
                    meta["series_count"] = comp_returned
                    meta["returned_series_count"] = comp_returned
                    meta["dropped_series_count"] = comp_dropped
                    meta["truncated"] = comp_truncated
                else:
                    analyzed = _prometheus_analysis(
                        bounded_result,
                        plan["result_mode"],
                        plan["topk_limit"],
                        plan["histogram_boundary"],
                        plan["histogram_quantiles"],
                    )
                    if plan["result_mode"] == "topk_series" and isinstance(analyzed, dict):
                        ret = int(analyzed.get("returned_series_count", returned_count))
                        meta["series_count"] = ret
                        meta["returned_series_count"] = ret
                        meta["dropped_series_count"] = max(0, source_count - ret)
                        meta["truncated"] = bool(analyzed.get("truncated", False))
                    elif plan["result_mode"] == "histogram":
                        rows = analyzed["data"]
                        analyzed["data"] = rows[: plan["max_series"]]
                        hist_truncated = len(rows) > plan["max_series"]
                        meta["analysis"] = {
                            "group_count": len(rows),
                            "returned_group_count": min(len(rows), plan["max_series"]),
                            "dropped_group_count": max(0, len(rows) - plan["max_series"]),
                            "truncated": hist_truncated,
                        }
                        meta["truncated"] = hist_truncated
                return {
                    "id": plan["id"],
                    "query": plan["query"],
                    "data": analyzed,
                    "meta": meta,
                    "execution": execution,
                }

            outputs = [output(plan) for plan in plans]
            if query_specs is None and queries is None and query:
                single = outputs[0]
                single.pop("id", None)
                return single
            return {
                "results": outputs,
                "meta": {
                    "query_count": len(outputs),
                    "request_count": len(requests),
                    "success_count": sum(
                        "error" not in item and "comparison_error" not in item for item in outputs
                    ),
                    "partial_count": sum("comparison_error" in item for item in outputs),
                    "error_count": sum("error" in item for item in outputs),
                    "elapsed_ms": elapsed_ms,
                    "shared_deadline_ms": shared_deadline_ms,
                },
            }
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_prometheus_metadata(
        mode: PrometheusMetadataMode,
        datasource_uid: str | None = None,
        datasource_name: str | None = None,
        metric: str | None = None,
        label: str | None = None,
        matchers: list[str] | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 200,
        page: int = 1,
    ) -> dict[str, Any]:
        """Discover Prometheus metric names, labels, values, metadata, or series."""
        try:
            resolved_mode = {
                "metrics": "metric_names",
                "labels": "label_names",
                "values": "label_values",
                "metadata": "metric_metadata",
            }.get(mode, mode)
            if resolved_mode not in {
                "metric_names",
                "label_names",
                "label_values",
                "metric_metadata",
                "series",
            } or (resolved_mode == "series" and not matchers):
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid metadata mode or required field.",
                    "Provide required mode inputs.",
                )
            label_name = ""
            if page < 1 or not 1 <= limit <= 200:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid pagination.",
                    "Use page >= 1 and limit from 1 through 200.",
                )
            if resolved_mode == "label_values":
                if not isinstance(label, str) or not PROMETHEUS_LABEL_RE.fullmatch(label):
                    raise ToolError(
                        "INVALID_INPUT",
                        "Invalid metadata mode or required field.",
                        "Provide required mode inputs.",
                    )
                label_name = label
            begin, finish = time_range(start, end, load_config().max_lookback_days)
            upstream_limit = max(200, min(page * limit, 1000))
            base: dict[str, Any] = {
                "start": begin.timestamp(),
                "end": finish.timestamp(),
                "limit": upstream_limit,
            }
            endpoints: dict[str, tuple[str, dict[str, Any]]] = {
                "metric_names": (
                    "/api/v1/label/__name__/values",
                    {**base, "match[]": matchers or []},
                ),
                "label_names": ("/api/v1/labels", {**base, "match[]": matchers or []}),
                "metric_metadata": (
                    "/api/v1/metadata",
                    {"metric": metric or "", "limit": upstream_limit},
                ),
                "series": ("/api/v1/series", {**base, "match[]": matchers or []}),
            }
            if resolved_mode == "label_values":
                endpoint, params = (
                    f"/api/v1/label/{label_name}/values",
                    {**base, "match[]": matchers or []},
                )
            else:
                endpoint, params = endpoints[resolved_mode]
            result = await query_backend(
                PROMETHEUS_TYPES,
                datasource_uid,
                datasource_name,
                endpoint,
                params,
            )
            values = result.get("data", []) if isinstance(result, dict) else result
            if isinstance(values, list):
                items: list[Any] = values
            elif isinstance(values, dict) and resolved_mode == "metric_metadata":
                items = [{"metric": key, "metadata": val} for key, val in values.items()]
            else:
                items = [values]
            response = _paginate(items, page, limit)
            source_count = len(values) if isinstance(values, (list, dict)) else len(items)
            warnings = result.get("warnings", []) if isinstance(result, dict) else []
            response["meta"] = {
                "source_item_count": source_count,
                "upstream_limit": upstream_limit,
                "upstream_limit_reached": source_count >= upstream_limit,
                "completeness": "unknown"
                if source_count >= upstream_limit or warnings
                else "complete",
                "warnings": warnings,
            }
            return response
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_query_loki(
        query: str | None = None,
        queries: list[str] | None = None,
        datasource_uid: str | None = None,
        datasource_name: str | None = None,
        start: str = "now-1h",
        end: str = "now",
        step: int | None = None,
        instant: bool = False,
        direction: LokiDirection = "backward",
        limit: int = 100,
        result_mode: LokiResultMode = "raw",
        group_by_labels: list[str] | None = None,
        max_concurrency: int = 3,
    ) -> dict[str, Any]:
        """Run bounded LogQL query or deduplicated batch with one shared deadline."""
        try:
            expressions = ([query] if query is not None else []) + (queries or [])
            if (
                not expressions
                or len(expressions) > 10
                or any(
                    not isinstance(expression, str)
                    or not expression.strip()
                    or _EMPTY_LOKI_SELECTOR_RE.match(expression) is not None
                    for expression in expressions
                )
                or direction not in {"backward", "forward"}
                or not 1 <= limit <= 1000
            ):
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid Loki query inputs.",
                    "Use one to ten non-empty selectors, valid direction, and bounded limit.",
                )
            expressions = list(dict.fromkeys(expressions))
            if result_mode not in LOKI_RESULT_MODES:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid Loki result mode.",
                    "Use a documented Loki result mode.",
                )
            config = load_config()
            begin, finish = time_range(start, end, config.max_lookback_days)
            endpoint = "/loki/api/v1/query" if instant else "/loki/api/v1/query_range"
            params = [
                (
                    endpoint,
                    {
                        "query": expression,
                        "time": int(finish.timestamp() * 1e9),
                        "direction": direction,
                        "limit": limit,
                    }
                    if instant
                    else {
                        "query": expression,
                        "start": int(begin.timestamp() * 1e9),
                        "end": int(finish.timestamp() * 1e9),
                        "direction": direction,
                        "limit": limit,
                        "step": step,
                    },
                )
                for expression in expressions
            ]
            started = monotonic_time.monotonic()
            _, results, shared_deadline_ms = await query_batch_backend(
                "loki", datasource_uid, datasource_name, params, max_concurrency
            )
            elapsed_ms = int((monotonic_time.monotonic() - started) * 1000)

            def output(expression: str, result: Any) -> dict[str, Any]:
                if isinstance(result, ToolError):
                    return {"query": expression, "error": _error(result)}
                meta = _query_meta(
                    result,
                    begin,
                    finish,
                    step,
                    query_type="instant" if instant else "range",
                    elapsed_ms=elapsed_ms,
                )
                if meta.get("result_type") not in {"matrix", "vector"}:
                    if meta.get("point_count", 0) >= limit:
                        meta["truncated"] = True
                        meta["limit_reached"] = True
                return {
                    "query": expression,
                    "data": _loki_analysis(
                        result, result_mode, begin, finish, group_by_labels, limit=limit
                    ),
                    "meta": meta,
                }

            outputs = [
                output(expression, result)
                for expression, result in zip(expressions, results, strict=True)
            ]
            if queries is None and query:
                return outputs[0]
            return {
                "results": outputs,
                "meta": {
                    "query_count": len(outputs),
                    "elapsed_ms": elapsed_ms,
                    "shared_deadline_ms": shared_deadline_ms,
                },
            }
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_loki_metadata(
        mode: LokiMetadataMode,
        datasource_uid: str | None = None,
        datasource_name: str | None = None,
        label: str | None = None,
        matchers: list[str] | None = None,
        query: str | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 200,
        page: int = 1,
    ) -> dict[str, Any]:
        """Discover Loki labels, values, series, patterns, or index statistics."""
        try:
            resolved_mode = {
                "labels": "label_names",
                "values": "label_values",
            }.get(mode, mode)
            if (
                resolved_mode not in {"label_names", "label_values", "series", "stats", "patterns"}
                or (resolved_mode == "series" and not (query or matchers))
                or (resolved_mode in {"stats", "patterns"} and not query)
            ):
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid Loki metadata inputs.",
                    "Provide required mode fields.",
                )
            if page < 1 or not 1 <= limit <= 200:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid pagination.",
                    "Use page >= 1 and limit from 1 through 200.",
                )
            label_name = ""
            if resolved_mode == "label_values":
                if not isinstance(label, str) or not PROMETHEUS_LABEL_RE.fullmatch(label):
                    raise ToolError(
                        "INVALID_INPUT",
                        "Invalid Loki metadata inputs.",
                        "Provide required mode fields.",
                    )
                label_name = label
            begin, finish = time_range(start, end, load_config().max_lookback_days)
            suffixes = {
                "label_names": "/loki/api/v1/labels",
                "series": "/loki/api/v1/series",
                "stats": "/loki/api/v1/index/stats",
                "patterns": "/loki/api/v1/patterns",
            }
            endpoint = (
                f"/loki/api/v1/label/{label_name}/values"
                if resolved_mode == "label_values"
                else suffixes[resolved_mode]
            )
            result = await query_backend(
                "loki",
                datasource_uid,
                datasource_name,
                endpoint,
                {
                    "start": int(begin.timestamp() * 1e9),
                    "end": int(finish.timestamp() * 1e9),
                    "match[]": None
                    if resolved_mode in {"patterns", "stats"}
                    else (matchers or ([query] if query else [])),
                    **(
                        {"query": query} if resolved_mode in {"patterns", "stats"} and query else {}
                    ),
                    "limit": None
                    if resolved_mode in {"patterns", "stats"}
                    else min(page * limit + 1, 1000),
                },
            )
            value = result.get("data", result) if isinstance(result, dict) else result
            return _paginate(value if isinstance(value, list) else [value], page, limit)
        except ToolError as error:
            return _error(error)

    def _resolve_min_interval_seconds(
        panel: dict[str, Any],
        target: dict[str, Any] | None,
        source: dict[str, Any] | None,
        variables: dict[str, Any],
    ) -> int | None:
        candidates: list[Any] = []
        if isinstance(target, dict):
            candidates.append(target.get("interval"))
        candidates.append(panel.get("interval"))
        if isinstance(source, dict) and isinstance(source.get("jsonData"), dict):
            candidates.append(source["jsonData"].get("timeInterval"))
        for candidate in candidates:
            if not isinstance(candidate, str) or not candidate.strip():
                continue
            resolved = _substitute_variables(candidate.strip(), variables)
            try:
                return max(1, int(parse_duration(resolved).total_seconds()))
            except ToolError:
                continue
        return None

    async def _resolve_dynamic_variables(
        dashboard: dict[str, Any],
        panels: list[dict[str, Any]],
        resolved_vars: dict[str, Any],
        explicit_vars: dict[str, Any] | None,
        begin: datetime,
        finish: datetime,
    ) -> list[str]:
        referenced: set[str] = set()
        for panel in panels:
            for var_name in panel.get("variables") or []:
                if isinstance(var_name, str):
                    referenced.add(var_name)
        if not referenced:
            return []
        client = _client()
        warnings: list[str] = []
        for entry in _dashboard_variable_entries(dashboard):
            name = entry.get("name")
            if not isinstance(name, str) or name not in referenced:
                continue
            if (
                explicit_vars
                and name in explicit_vars
                and explicit_vars[name]
                not in (
                    "$__all",
                    ["$__all"],
                )
            ):
                continue
            if entry.get("type") != "query":
                continue
            if isinstance(entry.get("allValue"), str) and entry["allValue"]:
                continue
            raw_def = entry.get("definition")
            if not isinstance(raw_def, str) or not raw_def.strip():
                raw_q = entry.get("query")
                raw_def = raw_q.get("query") if isinstance(raw_q, dict) else raw_q
            if not isinstance(raw_def, str) or not raw_def.strip():
                continue
            depends_on_override = bool(
                explicit_vars and _referenced_variables(raw_def, set(explicit_vars))
            )
            current = entry.get("current")
            cur_val = current.get("value") if isinstance(current, dict) else current
            if cur_val not in (None, "", "$__all", ["$__all"]) and not depends_on_override:
                continue
            match = _LABEL_VALUES_RE.match(raw_def)
            if not match:
                continue
            selector_tpl, label_name = match.group(1), match.group(2)
            if not PROMETHEUS_LABEL_RE.fullmatch(label_name):
                continue
            ds_spec = entry.get("datasource")
            ds_uid: str | None = None
            ds_type: str | None = None
            if isinstance(ds_spec, dict):
                if isinstance(ds_spec.get("uid"), str) and ds_spec["uid"]:
                    ds_uid = _substitute_variables(ds_spec["uid"], resolved_vars)
                if isinstance(ds_spec.get("type"), str) and ds_spec["type"]:
                    ds_type = ds_spec["type"].lower()
            elif isinstance(ds_spec, str) and ds_spec:
                ds_uid = _substitute_variables(ds_spec, resolved_vars)
            try:
                source = await client.datasource(ds_uid, None, ds_type or PROMETHEUS_TYPES)
                params: dict[str, Any] = {
                    "start": int(begin.timestamp()),
                    "end": int(finish.timestamp()),
                }
                if selector_tpl:
                    params["match[]"] = [_substitute_variables(selector_tpl.strip(), resolved_vars)]
                res = await client.datasource_request(
                    valid_uid(str(source["uid"])),
                    f"/api/v1/label/{label_name}/values",
                    params,
                    method="GET",
                )
                data = res.get("data") if isinstance(res, dict) else None
                if isinstance(data, list):
                    vals = [str(item) for item in data if item not in (None, "")]
                    if vals:
                        resolved_vars[name] = vals[0] if len(vals) == 1 else vals
            except Exception as error:
                LOG.warning(
                    "Dynamic dashboard variable resolution failed (error_type=%s)",
                    type(error).__name__,
                )
                warnings.append(
                    "One or more dynamic dashboard variables could not be resolved; "
                    "dashboard defaults were retained."
                )
                continue
        return warnings

    def _resolve_scrape_interval_seconds(
        source: dict[str, Any] | None,
        variables: dict[str, Any],
    ) -> int:
        if isinstance(source, dict) and isinstance(source.get("jsonData"), dict):
            raw = source["jsonData"].get("timeInterval")
            if isinstance(raw, str) and raw.strip():
                resolved = _substitute_variables(raw.strip(), variables)
                try:
                    return max(1, int(parse_duration(resolved).total_seconds()))
                except ToolError:
                    pass
        return 15

    @_tool()
    async def grafana_run_panel_query(
        dashboard_uid: str,
        panel_id: int | None = None,
        panel_ids: list[int] | None = None,
        start: str | None = None,
        end: str | None = None,
        variables: dict[str, Any] | None = None,
        step: int | None = None,
        result_mode: str = "compact",
        max_series: int = 100,
    ) -> dict[str, Any]:
        """Resolve dashboard variables and execute one or more panels' queries."""
        try:
            batch_mode = panel_ids is not None
            requested_ids = (
                list(panel_ids)
                if panel_ids is not None
                else ([panel_id] if panel_id is not None else [])
            )
            if not requested_ids or any(
                not isinstance(pid, int) or pid < 1 for pid in requested_ids
            ):
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid panel_id.",
                    "Use a positive panel_id or non-empty panel_ids list.",
                )
            config = load_config()
            client = _client()
            raw_dash = await client.request(
                "GET", f"/api/dashboards/uid/{valid_uid(dashboard_uid)}"
            )
            dashboard, _ = _unwrap_dashboard_envelope(raw_dash)
            matched_panels = _dashboard_panels(dashboard, panel_ids=requested_ids)
            by_id = {p["id"]: p for p in matched_panels if isinstance(p.get("id"), int)}
            missing = [pid for pid in requested_ids if pid not in by_id]
            if missing:
                raise ToolError(
                    "NOT_FOUND",
                    f"Panel {missing[0]} was not found in dashboard.",
                    "Inspect panel IDs with grafana_get_dashboard(mode='summary').",
                )
            raw_time = dashboard.get("time")
            dash_time = raw_time if isinstance(raw_time, dict) else {}
            eff_start = start or (str(dash_time.get("from")) if dash_time.get("from") else "now-1h")
            eff_end = end or (str(dash_time.get("to")) if dash_time.get("to") else "now")
            begin, finish = time_range(eff_start, eff_end, config.max_lookback_days)
            base_step = step if step is not None else _automatic_step(begin, finish, 300)
            span_seconds = max(1, int((finish - begin).total_seconds()))
            resolved_vars = _variable_defaults(dashboard)
            if variables:
                resolved_vars.update(variables)
            ordered_panels = [by_id[pid] for pid in requested_ids]
            variable_warnings = await _resolve_dynamic_variables(
                dashboard, ordered_panels, resolved_vars, variables, begin, finish
            )

            begin_iso = begin.isoformat()
            finish_iso = finish.isoformat()
            from_ms = int(begin.timestamp() * 1000)
            to_ms = int(finish.timestamp() * 1000)

            def _panel_macros(chosen_step: int, scrape_sec: int) -> dict[str, str]:
                rate_sec = max(chosen_step + scrape_sec, 4 * scrape_sec)
                return {
                    "__interval": f"{chosen_step}s",
                    "__interval_ms": str(chosen_step * 1000),
                    "__auto": f"{chosen_step}s",
                    "__rate_interval": f"{rate_sec}s",
                    "__range": f"{span_seconds}s",
                    "__range_s": str(span_seconds),
                    "__range_ms": str(span_seconds * 1000),
                    "__from": str(from_ms),
                    "__to": str(to_ms),
                }

            async def _execute_panel(panel: dict[str, Any]) -> dict[str, Any]:
                pid = int(panel["id"])
                panel_min_sec = _resolve_min_interval_seconds(panel, None, None, resolved_vars)
                panel_step = (
                    step
                    if step is not None
                    else (max(base_step, panel_min_sec) if panel_min_sec else base_step)
                )
                targets = [
                    t
                    for t in (panel.get("targets") or [])
                    if isinstance(t, dict) and not t.get("hide")
                ]
                if not targets:
                    empty_out: dict[str, Any] = {
                        "panel_id": pid,
                        "title": panel.get("title"),
                        "type": panel.get("type"),
                        "targets": [],
                    }
                    if not batch_mode:
                        empty_out["resolved_variables"] = resolved_vars
                    return empty_out
                panel_ds = panel.get("datasource")

                def _extract_ds_spec(
                    spec_value: Any,
                ) -> tuple[str | None, str | None]:
                    uid_val: str | None = None
                    type_val: str | None = None
                    if isinstance(spec_value, dict):
                        raw_uid = spec_value.get("uid")
                        if isinstance(raw_uid, str) and raw_uid:
                            uid_val = _substitute_variables(raw_uid, resolved_vars)
                        raw_type = spec_value.get("type")
                        if isinstance(raw_type, str) and raw_type:
                            type_val = raw_type.lower()
                    elif isinstance(spec_value, str) and spec_value:
                        uid_val = _substitute_variables(spec_value, resolved_vars)
                    return uid_val, type_val

                def _is_expr_target(uid_val: str | None, type_val: str | None) -> bool:
                    return uid_val in {"__expr__", "-100"} or type_val in {"__expr__", "expr"}

                # Pre-batch generic (non-Prom/Loki, non-__expr__) targets into one ds/query call.
                batched_ds_indices: dict[int, tuple[int, str, str, str, dict[str, Any]]] = {}
                batched_ds_errors: dict[int, dict[str, Any]] = {}
                batched_ds_results: dict[str, Any] = {}
                generic_queries: list[dict[str, Any]] = []
                for idx, target in enumerate(targets, start=1):
                    ref_id = str(target.get("refId", f"Q{idx}"))
                    ds_uid, ds_type = _extract_ds_spec(target.get("datasource") or panel_ds)
                    if _is_expr_target(ds_uid, ds_type):
                        continue
                    try:
                        lookup_uid = (
                            None if ds_uid in {None, "", "-- Grafana --", "grafana"} else ds_uid
                        )
                        source = await client.datasource(lookup_uid, None, ds_type)
                        resolved_ds_uid = str(source["uid"])
                        resolved_ds_type = str(source.get("type", "")).lower()
                        expr_val = target.get("expr")
                        if (
                            isinstance(expr_val, str)
                            and expr_val.strip()
                            and (resolved_ds_type in PROMETHEUS_TYPES or resolved_ds_type == "loki")
                        ):
                            continue
                        min_sec = _resolve_min_interval_seconds(
                            panel, target, source, resolved_vars
                        )
                        chosen_step = (
                            step
                            if step is not None
                            else (max(base_step, min_sec) if min_sec else base_step)
                        )
                        scrape_sec = _resolve_scrape_interval_seconds(source, resolved_vars)
                        all_vars = {**_panel_macros(chosen_step, scrape_sec), **resolved_vars}
                        sub_target = _substitute_structure(target, all_vars)
                        sub_target["refId"] = ref_id
                        sub_target["datasource"] = {
                            "uid": resolved_ds_uid,
                            "type": source.get("type"),
                        }
                        _validate_readonly_ds_queries(
                            [sub_target], datasource_type=resolved_ds_type
                        )
                        batched_ds_indices[idx] = (
                            chosen_step,
                            ref_id,
                            resolved_ds_uid,
                            resolved_ds_type,
                            sub_target,
                        )
                        generic_queries.append(sub_target)
                    except ToolError as target_error:
                        batched_ds_errors[idx] = {"refId": ref_id, "error": _error(target_error)}

                if generic_queries:
                    try:
                        batch_ds_res = await client.query_ds(
                            queries=generic_queries,
                            from_ms=from_ms,
                            to_ms=to_ms,
                        )
                        if (
                            len(generic_queries) > 1
                            and isinstance(batch_ds_res, dict)
                            and isinstance(batch_ds_res.get("results"), dict)
                        ):
                            for q_item in generic_queries:
                                q_ref = str(q_item["refId"])
                                batched_ds_results[q_ref] = batch_ds_res["results"].get(
                                    q_ref, batch_ds_res
                                )
                        else:
                            for q_item in generic_queries:
                                batched_ds_results[str(q_item["refId"])] = batch_ds_res
                    except ToolError as batch_err:
                        if len(generic_queries) == 1:
                            for idx, (_, ref_id, _, _, _) in batched_ds_indices.items():
                                batched_ds_errors[idx] = {
                                    "refId": ref_id,
                                    "error": _error(batch_err),
                                }
                        else:

                            async def _run_single_ds(
                                idx: int, ref_id: str, sub_target: dict[str, Any]
                            ) -> None:
                                try:
                                    res = await client.query_ds(
                                        queries=[sub_target],
                                        from_ms=from_ms,
                                        to_ms=to_ms,
                                    )
                                    batched_ds_results[ref_id] = (
                                        res["results"].get(ref_id, res)
                                        if isinstance(res, dict)
                                        and isinstance(res.get("results"), dict)
                                        else res
                                    )
                                except ToolError as item_err:
                                    batched_ds_errors[idx] = {
                                        "refId": ref_id,
                                        "error": _error(item_err),
                                    }

                            await asyncio.gather(
                                *(
                                    _run_single_ds(idx, ref_id, sub_target)
                                    for idx, (_, ref_id, _, _, sub_target) in (
                                        batched_ds_indices.items()
                                    )
                                )
                            )

                async def _execute_target(
                    idx: int, target: dict[str, Any]
                ) -> tuple[int, dict[str, Any]]:
                    ref_id = str(target.get("refId", f"Q{idx}"))
                    if idx in batched_ds_errors:
                        return panel_step, batched_ds_errors[idx]
                    if idx in batched_ds_indices:
                        chosen_step, b_ref, b_uid, b_type, sub_target = batched_ds_indices[idx]
                        return chosen_step, {
                            "refId": b_ref,
                            "datasource_uid": b_uid,
                            "datasource_type": b_type,
                            "query": sub_target,
                            "result": _limited(batched_ds_results.get(b_ref)),
                        }
                    try:
                        ds_uid, ds_type = _extract_ds_spec(target.get("datasource") or panel_ds)
                        if _is_expr_target(ds_uid, ds_type):
                            expr_vars: dict[str, Any] = {
                                **_panel_macros(panel_step, 15),
                                **resolved_vars,
                            }
                            sibling_by_ref = {
                                str(sib.get("refId", f"Q{s_idx}")): sib
                                for s_idx, sib in enumerate(targets, start=1)
                            }

                            def _referenced_refs(item: dict[str, Any]) -> set[str]:
                                refs: set[str] = set()
                                raw_expr = item.get("expression")
                                if isinstance(raw_expr, str):
                                    if raw_expr in sibling_by_ref:
                                        refs.add(raw_expr)
                                    for m_simple, m_braced in re.findall(
                                        r"\$(?:([A-Za-z0-9_]+)|\{([A-Za-z0-9_]+)\})", raw_expr
                                    ):
                                        cand = m_simple or m_braced
                                        if cand in sibling_by_ref:
                                            refs.add(cand)
                                return refs

                            needed_refs = {ref_id}
                            frontier = _referenced_refs(target)
                            if not frontier:
                                needed_refs.update(sibling_by_ref)
                            else:
                                while frontier:
                                    nxt = frontier.pop()
                                    if nxt not in needed_refs and nxt in sibling_by_ref:
                                        needed_refs.add(nxt)
                                        frontier.update(_referenced_refs(sibling_by_ref[nxt]))

                            expr_queries: list[dict[str, Any]] = []
                            for s_idx, sibling in enumerate(targets, start=1):
                                s_ref = str(sibling.get("refId", f"Q{s_idx}"))
                                if s_ref not in needed_refs:
                                    continue
                                s_uid, s_type = _extract_ds_spec(
                                    sibling.get("datasource") or panel_ds
                                )
                                sub_sibling = _substitute_structure(sibling, expr_vars)
                                sub_sibling["refId"] = s_ref
                                if _is_expr_target(s_uid, s_type):
                                    sub_sibling["datasource"] = {
                                        "type": "__expr__",
                                        "uid": "__expr__",
                                    }
                                    s_resolved_type = "__expr__"
                                else:
                                    if s_uid in {None, "", "-- Grafana --", "grafana"}:
                                        s_uid = None
                                    s_source = await client.datasource(s_uid, None, s_type)
                                    sub_sibling["datasource"] = {
                                        "uid": str(s_source["uid"]),
                                        "type": s_source.get("type"),
                                    }
                                    sub_sibling.setdefault("intervalMs", panel_step * 1000)
                                    sub_sibling.setdefault("maxDataPoints", 300)
                                    s_resolved_type = str(s_source.get("type", "")).lower()
                                _validate_readonly_ds_queries(
                                    [sub_sibling], datasource_type=s_resolved_type
                                )
                                expr_queries.append(sub_sibling)
                            ds_res = await client.query_ds(
                                queries=expr_queries,
                                from_ms=from_ms,
                                to_ms=to_ms,
                            )
                            ref_payload = (
                                ds_res.get("results", {}).get(ref_id, ds_res)
                                if isinstance(ds_res, dict)
                                and isinstance(ds_res.get("results"), dict)
                                else ds_res
                            )
                            sub_target = _substitute_structure(target, expr_vars)
                            expr_out: dict[str, Any] = {
                                "refId": ref_id,
                                "datasource_uid": "__expr__",
                                "datasource_type": "__expr__",
                                "query": sub_target,
                                "result": _limited(ref_payload),
                            }
                            if isinstance(sub_target.get("expression"), str):
                                expr_out["expression"] = sub_target["expression"]
                            return panel_step, expr_out
                        if ds_uid in {None, "", "-- Grafana --", "grafana"}:
                            ds_uid = None
                        source = await client.datasource(ds_uid, None, ds_type)
                        resolved_ds_uid = str(source["uid"])
                        resolved_ds_type = str(source.get("type", "")).lower()
                        min_sec = _resolve_min_interval_seconds(
                            panel, target, source, resolved_vars
                        )
                        chosen_step = (
                            step
                            if step is not None
                            else (max(base_step, min_sec) if min_sec else base_step)
                        )
                        scrape_sec = _resolve_scrape_interval_seconds(source, resolved_vars)
                        all_vars = {**_panel_macros(chosen_step, scrape_sec), **resolved_vars}
                        expr = target.get("expr")
                        is_instant_only = bool(target.get("instant")) and (
                            target.get("range") is False
                        )
                        if isinstance(expr, str) and expr.strip():
                            resolved_expr = _substitute_variables(expr, all_vars)
                            if resolved_ds_type in PROMETHEUS_TYPES:
                                prom_mode = cast(
                                    PrometheusResultMode,
                                    result_mode
                                    if result_mode in PROMETHEUS_RESULT_MODES
                                    else "compact",
                                )
                                if is_instant_only:
                                    prom_res = await grafana_query_prometheus(
                                        query=resolved_expr,
                                        datasource_uid=resolved_ds_uid,
                                        time=finish_iso,
                                        result_mode=prom_mode,
                                        max_series=max_series,
                                    )
                                else:
                                    prom_res = await grafana_query_prometheus(
                                        query=resolved_expr,
                                        datasource_uid=resolved_ds_uid,
                                        start=begin_iso,
                                        end=finish_iso,
                                        step=chosen_step,
                                        result_mode=prom_mode,
                                        max_series=max_series,
                                    )
                                return chosen_step, {
                                    "refId": ref_id,
                                    "datasource_uid": resolved_ds_uid,
                                    "datasource_type": resolved_ds_type,
                                    "expr": resolved_expr,
                                    "result": prom_res,
                                }
                            if resolved_ds_type == "loki":
                                loki_mode = cast(
                                    LokiResultMode,
                                    result_mode if result_mode in LOKI_RESULT_MODES else "sample",
                                )
                                loki_res = await grafana_query_loki(
                                    query=resolved_expr,
                                    datasource_uid=resolved_ds_uid,
                                    start=begin_iso,
                                    end=finish_iso,
                                    step=None if is_instant_only else chosen_step,
                                    instant=is_instant_only,
                                    result_mode=loki_mode,
                                )
                                return chosen_step, {
                                    "refId": ref_id,
                                    "datasource_uid": resolved_ds_uid,
                                    "datasource_type": resolved_ds_type,
                                    "expr": resolved_expr,
                                    "result": loki_res,
                                }
                        substituted_target = _substitute_structure(target, all_vars)
                        substituted_target["refId"] = ref_id
                        substituted_target["datasource"] = {
                            "uid": resolved_ds_uid,
                            "type": source.get("type"),
                        }
                        _validate_readonly_ds_queries(
                            [substituted_target], datasource_type=resolved_ds_type
                        )
                        ds_res = await client.query_ds(
                            queries=[substituted_target],
                            from_ms=from_ms,
                            to_ms=to_ms,
                        )
                        return chosen_step, {
                            "refId": ref_id,
                            "datasource_uid": resolved_ds_uid,
                            "datasource_type": resolved_ds_type,
                            "query": substituted_target,
                            "result": _limited(ds_res),
                        }
                    except ToolError as target_error:
                        return panel_step, {
                            "refId": ref_id,
                            "error": _error(target_error),
                        }

                pairs = await asyncio.gather(
                    *(_execute_target(idx, t) for idx, t in enumerate(targets, start=1))
                )
                if pairs:
                    panel_step = pairs[-1][0]
                target_outputs = [item for _, item in pairs]
                if batch_mode:
                    return {
                        "panel_id": pid,
                        "title": panel.get("title"),
                        "type": panel.get("type"),
                        "step": panel_step,
                        "targets": target_outputs,
                    }
                return {
                    "panel_id": pid,
                    "title": panel.get("title"),
                    "type": panel.get("type"),
                    "start": begin_iso,
                    "end": finish_iso,
                    "step": panel_step,
                    "resolved_variables": resolved_vars,
                    "targets": target_outputs,
                }

            if not batch_mode:
                output = await _execute_panel(ordered_panels[0])
                if variable_warnings:
                    output["warnings"] = variable_warnings
                return output
            sem = asyncio.Semaphore(3)

            async def _run_guarded(p: dict[str, Any]) -> dict[str, Any]:
                async with sem:
                    return await _execute_panel(p)

            panel_results = await asyncio.gather(*(_run_guarded(p) for p in ordered_panels))
            output = {
                "dashboard_uid": valid_uid(dashboard_uid),
                "start": begin_iso,
                "end": finish_iso,
                "resolved_variables": resolved_vars,
                "panels": list(panel_results),
            }
            if variable_warnings:
                output["warnings"] = variable_warnings
            return output
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_alerting(
        mode: AlertingMode,
        rule_uid: str | None = None,
        folder_uid: str | None = None,
        state: str | None = None,
        datasource_uid: str | None = None,
        rule_group: str | None = None,
        label_selectors: list[str] | None = None,
        limit: int = 100,
        page: int = 1,
    ) -> dict[str, Any]:
        """Read alert rules, versions, contact points, policies, silences, instances, or groups."""
        try:
            client = _client()
            if mode == "rules":
                if datasource_uid:
                    checked_ds = valid_uid(datasource_uid)
                    ds_rules = await client.datasource_request(
                        checked_ds, "/api/v1/rules", {}, method="GET"
                    )
                    groups = (
                        ds_rules.get("data", {}).get("groups", [])
                        if isinstance(ds_rules, dict) and isinstance(ds_rules.get("data"), dict)
                        else []
                    )
                    flattened: list[dict[str, Any]] = []
                    for group in groups if isinstance(groups, list) else []:
                        if not isinstance(group, dict):
                            continue
                        g_name = group.get("name")
                        if rule_group and g_name != rule_group:
                            continue
                        for r in (
                            group.get("rules", []) if isinstance(group.get("rules"), list) else []
                        ):
                            if not isinstance(r, dict):
                                continue
                            if state and r.get("state") != state:
                                continue
                            if not _matches_label_selectors(r.get("labels"), label_selectors):
                                continue
                            flattened.append({"group": g_name, **r})
                    return _paginate(flattened, page, limit)
                prov_res: Any
                ruler_res: Any
                prov_res, ruler_res = await asyncio.gather(
                    client.request(
                        "GET", "/api/v1/provisioning/alert-rules", query={"folderUID": folder_uid}
                    ),
                    client.request(
                        "GET",
                        "/api/prometheus/grafana/api/v1/rules",
                        query={"folderUID": folder_uid, "rule_group": rule_group},
                    ),
                    return_exceptions=True,
                )
                if isinstance(prov_res, ToolError):
                    raise prov_res
                if isinstance(prov_res, BaseException):
                    raise prov_res
                rules_list = prov_res if isinstance(prov_res, list) else [prov_res]
                warnings: list[str] = []
                if isinstance(ruler_res, BaseException):
                    runtime_map: dict[str, dict[str, Any]] = {}
                    warnings.append(
                        "Alert runtime state unavailable; state filtering may be incomplete."
                    )
                else:
                    runtime_map = _runtime_rules_by_uid(ruler_res)
                merged: list[dict[str, Any]] = []
                for item in rules_list:
                    if not isinstance(item, dict):
                        continue
                    uid_val = item.get("uid")
                    enriched = (
                        {**item, **runtime_map[uid_val]}
                        if isinstance(uid_val, str) and uid_val in runtime_map
                        else item
                    )
                    if rule_group and enriched.get("ruleGroup") != rule_group:
                        continue
                    if state and enriched.get("state") != state:
                        continue
                    if not _matches_label_selectors(enriched.get("labels"), label_selectors):
                        continue
                    merged.append(enriched)
                out = _paginate(merged, page, limit)
                if warnings:
                    out["warnings"] = warnings
                return out
            if mode == "rule" and rule_uid:
                checked_rule = valid_uid(rule_uid)
                rule_res: Any
                rule_res, ruler_res = await asyncio.gather(
                    client.request("GET", f"/api/v1/provisioning/alert-rules/{checked_rule}"),
                    client.request("GET", "/api/prometheus/grafana/api/v1/rules"),
                    return_exceptions=True,
                )
                if isinstance(rule_res, ToolError):
                    raise rule_res
                if isinstance(rule_res, BaseException):
                    raise rule_res
                rule_obj = rule_res
                warnings = []
                if isinstance(rule_obj, dict):
                    if isinstance(ruler_res, BaseException):
                        warnings.append("Alert runtime state could not be loaded.")
                    else:
                        runtime_map = _runtime_rules_by_uid(ruler_res)
                        if checked_rule in runtime_map:
                            rule_obj = {**rule_obj, **runtime_map[checked_rule]}
                out = _paginate([rule_obj], page, limit)
                if warnings:
                    out["warnings"] = warnings
                return out
            if mode == "versions" and rule_uid:
                versions = await client.request(
                    "GET", f"/api/v1/provisioning/alert-rules/{valid_uid(rule_uid)}/versions"
                )
                return _paginate(
                    versions if isinstance(versions, list) else [versions], page, limit
                )
            if mode == "contact_points":
                cp = await client.request("GET", "/api/v1/provisioning/contact-points")
                return _paginate(_contact_point_metadata(cp), page, limit)
            if mode == "policies":
                pol = await client.request("GET", "/api/v1/provisioning/policies")
                return _paginate(pol if isinstance(pol, list) else [pol], page, limit)
            if mode == "mute_timings":
                mt = await client.request("GET", "/api/v1/provisioning/mute-timings")
                return _paginate(mt if isinstance(mt, list) else [mt], page, limit)
            if mode == "silences":
                am_target = valid_uid(datasource_uid) if datasource_uid else "grafana"
                sil = await client.request("GET", f"/api/alertmanager/{am_target}/api/v2/silences")
                return _paginate(sil if isinstance(sil, list) else [sil], page, limit)
            if mode == "notification_groups":
                am_target = valid_uid(datasource_uid) if datasource_uid else "grafana"
                groups_res = await client.request(
                    "GET", f"/api/alertmanager/{am_target}/api/v2/alerts/groups"
                )
                return _paginate(
                    groups_res if isinstance(groups_res, list) else [groups_res], page, limit
                )
            if mode == "instances":
                if datasource_uid:
                    inst = await client.datasource_request(
                        valid_uid(datasource_uid), "/api/v1/alerts", {}, method="GET"
                    )
                else:
                    inst = await client.request(
                        "GET", "/api/prometheus/grafana/api/v1/alerts", query={"state": state}
                    )
                raw_alerts = (
                    inst.get("data", {}).get("alerts", inst)
                    if isinstance(inst, dict) and isinstance(inst.get("data"), dict)
                    else inst
                )
                alerts_list = raw_alerts if isinstance(raw_alerts, list) else [raw_alerts]
                alert_state_aliases = {
                    "firing": "firing",
                    "alerting": "firing",
                    "inactive": "inactive",
                    "normal": "inactive",
                    "ok": "inactive",
                }

                def _matches_alert_state(raw_state: Any, wanted: str | None) -> bool:
                    if not wanted:
                        return True
                    if not isinstance(raw_state, str):
                        return False
                    base_raw = raw_state.split(" (", 1)[0].strip().lower()
                    base_want = wanted.strip().lower()
                    return base_raw == base_want or alert_state_aliases.get(
                        base_raw, base_raw
                    ) == alert_state_aliases.get(base_want, base_want)

                filtered_alerts = [
                    alert
                    for alert in alerts_list
                    if isinstance(alert, dict)
                    and _matches_alert_state(alert.get("state"), state)
                    and _matches_label_selectors(alert.get("labels"), label_selectors)
                ]
                return _paginate(filtered_alerts, page, limit)
            raise ToolError(
                "INVALID_INPUT",
                "Invalid alerting mode.",
                "Provide mode and rule UID when required.",
            )
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_folders(
        mode: FoldersMode,
        folder_uid: str | None = None,
        parent_uid: str | None = None,
        query: str | None = None,
        limit: int = 100,
        page: int = 1,
    ) -> dict[str, Any]:
        """List folders or get one folder."""
        try:
            if mode == "list":
                value = await _client().request(
                    "GET", "/api/folders", query={"parentUid": parent_uid}
                )
                folders = value if isinstance(value, list) else []
                if query:
                    needle = query.lower()
                    folders = [
                        f
                        for f in folders
                        if isinstance(f, dict) and needle in str(f.get("title", "")).lower()
                    ]
                return _paginate(folders, page, limit)
            if mode == "get" and folder_uid:
                return _limited(
                    await _client().request("GET", f"/api/folders/{valid_uid(folder_uid)}")
                )
            raise ToolError("INVALID_INPUT", "Invalid folder mode.", "Use list, or get with UID.")
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_annotations(
        mode: AnnotationsMode = "list",
        from_time: str | None = None,
        to_time: str | None = None,
        tags: list[str] | None = None,
        tag: str | None = None,
        match_any: bool = False,
        type: AnnotationEventType | None = None,
        dashboard_uid: str | None = None,
        panel_id: int | None = None,
        limit: int = 100,
        page: int = 1,
    ) -> dict[str, Any]:
        """Read annotations or annotation tags using Grafana's GET endpoints."""
        try:
            if page < 1 or not 1 <= limit <= 200:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid pagination.",
                    "Use page >= 1 and limit from 1 through 200.",
                )
            if mode == "tags":
                res = await _client().request(
                    "GET",
                    "/api/annotations/tags",
                    query={"tag": tag, "limit": min(limit * page + 1, 201)},
                )
                tag_items = (
                    res.get("result", {}).get("tags", [])
                    if isinstance(res, dict) and isinstance(res.get("result"), dict)
                    else (res if isinstance(res, list) else [])
                )
                return _paginate(tag_items, page, limit)
            if mode != "list":
                raise ToolError("INVALID_INPUT", "Invalid annotations mode.", "Use list or tags.")
            begin, finish = time_range(from_time, to_time, load_config().max_lookback_days)
            result = await _client().request(
                "GET",
                "/api/annotations",
                query={
                    "from": int(begin.timestamp() * 1000),
                    "to": int(finish.timestamp() * 1000),
                    "tags": tags or [],
                    "matchAny": str(match_any).lower(),
                    "type": type,
                    "dashboardUID": dashboard_uid,
                    "panelId": panel_id,
                    "limit": min(limit * page + 1, 1000),
                },
            )
            return _paginate(result if isinstance(result, list) else [], page, limit)
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_build_link(
        kind: LinkKind,
        dashboard_uid: str | None = None,
        slug: str | None = None,
        panel_id: int | None = None,
        datasource_uid: str | None = None,
        query: str | None = None,
        query_language: str | None = None,
        from_time: str | None = None,
        to_time: str | None = None,
        variables: dict[str, str | list[str]] | None = None,
    ) -> dict[str, Any]:
        """Build a same-origin Grafana dashboard, panel, or Explore link without network access."""
        try:
            if kind not in {"dashboard", "panel", "explore"}:
                raise ToolError(
                    "INVALID_INPUT", "Invalid link kind.", "Use dashboard, panel, or explore."
                )
            params: dict[str, Any] = {
                "from": from_time,
                "to": to_time,
                **{f"var-{k}": v for k, v in (variables or {}).items()},
            }
            if kind in {"dashboard", "panel"}:
                if not dashboard_uid:
                    raise ToolError(
                        "INVALID_INPUT", "Dashboard UID is required.", "Provide dashboard_uid."
                    )
                path = f"d/{valid_uid(dashboard_uid)}/{slug or ''}"
                if kind == "panel":
                    params["viewPanel"] = panel_id
            else:
                path, params = (
                    "explore",
                    {
                        **params,
                        "left": json.dumps(
                            {
                                "datasource": datasource_uid,
                                "queries": [{"expr": query, "queryType": query_language}],
                            }
                        ),
                    },
                )
            params = {key: value for key, value in params.items() if value is not None}
            base_url = load_config().url
            built_url = urljoin(base_url, path) + (
                "?" + urlencode(params, doseq=True) if params else ""
            )
            if kind == "explore":
                panes_params: dict[str, Any] = {
                    "schemaVersion": 1,
                    "panes": json.dumps(
                        {
                            "a": {
                                "datasource": datasource_uid,
                                "queries": [
                                    {"refId": "A", "expr": query, "queryType": query_language}
                                ],
                                "range": {
                                    "from": from_time or "now-1h",
                                    "to": to_time or "now",
                                },
                            }
                        }
                    ),
                    **{f"var-{k}": v for k, v in (variables or {}).items() if v is not None},
                }
                return {
                    "url": built_url,
                    "panes_url": urljoin(base_url, "explore")
                    + "?"
                    + urlencode(panes_params, doseq=True),
                }
            return {"url": built_url}
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_dashboard_screenshot(
        dashboard_uid: str,
        panel_id: int | None = None,
        from_time: str | None = None,
        to_time: str | None = None,
        variables: dict[str, str | list[str]] | None = None,
        width: int | None = None,
        height: int | None = None,
        theme: ScreenshotTheme | None = None,
        output_name: str | None = None,
        org_id: int | str | None = None,
        prefer_server_render: bool = True,
    ) -> dict[str, Any]:
        """Capture a dashboard or panel PNG via Grafana Image Renderer or isolated Chromium."""
        try:
            config = load_config()
            checked_uid = valid_uid(dashboard_uid)
            checked_org = normalize_org_id(org_id)
            if from_time is not None or to_time is not None:
                time_range(from_time, to_time, config.max_lookback_days)
            if prefer_server_render:
                render_path, render_params = render_url(
                    config,
                    checked_uid,
                    panel_id,
                    from_time,
                    to_time,
                    variables,
                    width,
                    height,
                    theme,
                    org_id=checked_org,
                )
                try:
                    raw_bytes, content_type = await _client().request_bytes(
                        render_path,
                        query=render_params,
                        accept="image/png",
                        org_id=checked_org,
                    )
                    if "image/png" in content_type.lower() and raw_bytes.startswith(_PNG_MAGIC):
                        name = output_name or (
                            f"{checked_uid}-panel-{panel_id}.png"
                            if panel_id is not None
                            else f"{checked_uid}.png"
                        )
                        target = safe_output_path(config.screenshot_dir, name)
                        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                        try:
                            fd = os.open(target, flags, 0o600)
                        except OSError as exc:
                            if exc.errno == errno.ELOOP:
                                raise ToolError(
                                    "INVALID_INPUT",
                                    "Screenshot target cannot be a symlink.",
                                    "Choose another output name.",
                                ) from exc
                            raise
                        with os.fdopen(fd, "wb") as handle:
                            os.fchmod(handle.fileno(), 0o600)
                            handle.write(raw_bytes)
                        return {
                            "path": str(target),
                            "url": urljoin(config.url, render_path.lstrip("/")),
                            "source": "server_render",
                            "bytes": len(raw_bytes),
                        }
                except ToolError as render_err:
                    if render_err.error_code not in {
                        "NOT_FOUND",
                        "FORBIDDEN",
                        "UPSTREAM_ERROR",
                        "TIMEOUT",
                    }:
                        raise
            result = await screenshot(
                config,
                checked_uid,
                panel_id,
                from_time,
                to_time,
                variables,
                width,
                height,
                theme,
                output_name,
                org_id=checked_org,
            )
            return {**result, "source": "playwright"}
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_browser_page_info(
        path: str, include_text: bool = False, max_links: int = 20
    ) -> dict[str, Any]:
        """Return sanitized same-origin page title, path, and bounded text."""
        try:
            if not 1 <= max_links <= 100:
                raise ToolError("INVALID_INPUT", "Invalid max_links.", "Use 1 through 100.")
            return await page_info(load_config(), path, include_text, max_links)
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_raw_api(
        path: str,
        query: dict[str, str] | None = None,
        org_id: int | str | None = None,
    ) -> dict[str, Any]:
        """Read a permitted Grafana API path with GET only."""
        try:
            checked_org = normalize_org_id(org_id)
            req_kwargs: dict[str, Any] = {"query": query}
            if checked_org is not None:
                req_kwargs["org_id"] = checked_org
            return _limited(await _client().request("GET", raw_api_path(path), **req_kwargs))
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_query_datasource(
        mode: DatasourceQueryMode = "query",
        datasource_uid: str | None = None,
        datasource_name: str | None = None,
        queries: list[dict[str, Any]] | None = None,
        query: dict[str, Any] | None = None,
        start: str = "now-1h",
        end: str = "now",
        max_data_points: int = 300,
        org_id: int | str | None = None,
    ) -> dict[str, Any]:
        """Run read-only /api/ds/query against any datasource, or fetch query schema hints."""
        try:
            if not 1 <= max_data_points <= 5000:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid max_data_points.",
                    "Use max_data_points from 1 through 5000.",
                )
            checked_org = normalize_org_id(org_id)
            client = _client()
            source = (
                await client.datasource(datasource_uid, datasource_name, None, org_id=checked_org)
                if checked_org is not None
                else await client.datasource(datasource_uid, datasource_name, None)
            )
            resolved_uid = valid_uid(str(source["uid"]))
            resolved_type = str(source.get("type", ""))
            if mode == "schema":
                return {
                    "datasource": {
                        "uid": resolved_uid,
                        "name": source.get("name"),
                        "type": resolved_type,
                    },
                    **_schema_hint_for_type(resolved_type),
                }
            if mode != "query":
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid datasource query mode.",
                    "Use query or schema.",
                )
            raw_queries = ([query] if query is not None else []) + (queries or [])
            _validate_readonly_ds_queries(raw_queries, datasource_type=resolved_type)
            begin, finish = time_range(start, end, load_config().max_lookback_days)
            prepared: list[dict[str, Any]] = []
            for idx, item in enumerate(raw_queries, start=1):
                entry = dict(item)
                entry.setdefault("refId", f"Q{idx}")
                entry["datasource"] = {"uid": resolved_uid, "type": resolved_type}
                entry["maxDataPoints"] = min(
                    max_data_points,
                    int(entry["maxDataPoints"])
                    if isinstance(entry.get("maxDataPoints"), int) and entry["maxDataPoints"] > 0
                    else max_data_points,
                )
                prepared.append(entry)
            query_kwargs: dict[str, Any] = {
                "queries": prepared,
                "from_ms": int(begin.timestamp() * 1000),
                "to_ms": int(finish.timestamp() * 1000),
            }
            if checked_org is not None:
                query_kwargs["org_id"] = checked_org
            result = await client.query_ds(**query_kwargs)
            return _limited(result)
        except ToolError as error:
            return _error(error)

    @_tool()
    async def grafana_query_tempo(
        mode: TempoMode,
        datasource_uid: str | None = None,
        datasource_name: str | None = None,
        query: str | None = None,
        trace_id: str | None = None,
        compare_trace_id: str | None = None,
        tag: str | None = None,
        start: str | None = None,
        end: str | None = None,
        step: int | None = None,
        limit: int = 20,
        format: TempoFormat = "auto",
    ) -> dict[str, Any]:
        """Read Tempo traces, diffs, exceptions, trace metrics, or attribute metadata."""
        try:
            if not 1 <= limit <= 200:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid Tempo limit.",
                    "Use limit from 1 through 200.",
                )
            resolved_mode = {
                "tags": "attribute_names",
                "tag_names": "attribute_names",
                "tag_values": "attribute_values",
            }.get(mode, mode)
            begin, finish = time_range(start, end, load_config().max_lookback_days)
            start_s, end_s = int(begin.timestamp()), int(finish.timestamp())
            method_override: str | None = None
            headers: dict[str, str] | None = None
            if resolved_mode == "trace" and trace_id:
                endpoint, params = f"/api/v2/traces/{valid_uid(trace_id, 'trace_id')}", {}
                if format == "auto":
                    headers = {"Accept": "application/vnd.grafana.llm, application/json"}
            elif resolved_mode == "search":
                endpoint, params = (
                    "/api/search",
                    {
                        "start": start_s,
                        "end": end_s,
                        "limit": limit,
                        **({"q": query} if query else {}),
                    },
                )
                if format == "auto":
                    headers = {"Accept": "application/vnd.grafana.llm, application/json"}
            elif resolved_mode == "exceptions":
                exc_expr = '{ status = error || event:name = "exception" }'
                if query and query.strip():
                    q_trimmed = query.strip()
                    if q_trimmed.startswith("{"):
                        exc_expr = f"({q_trimmed}) && {exc_expr}"
                    else:
                        escaped_svc = q_trimmed.replace("\\", "\\\\").replace('"', '\\"')
                        exc_expr = (
                            f'{{ resource.service.name = "{escaped_svc}" '
                            '&& (status = error || event:name = "exception") }'
                        )
                endpoint, params = (
                    "/api/search",
                    {
                        "start": start_s,
                        "end": end_s,
                        "limit": limit,
                        "q": exc_expr,
                    },
                )
                if format == "auto":
                    headers = {"Accept": "application/vnd.grafana.llm, application/json"}
            elif resolved_mode == "diff" and trace_id and compare_trace_id:
                method_override = "POST"
                endpoint = "/api/v2/traces/diff"
                base_side: dict[str, Any] = {"traceId": valid_uid(trace_id, "trace_id")}
                compare_side: dict[str, Any] = {
                    "traceId": valid_uid(compare_trace_id, "compare_trace_id")
                }
                if start is not None or end is not None:
                    base_side["start"] = start_s
                    base_side["end"] = end_s
                    compare_side["start"] = start_s
                    compare_side["end"] = end_s
                params = {"base": base_side, "compare": compare_side}
            elif resolved_mode == "metrics" and query:
                endpoint, params = (
                    ("/api/metrics/query_range" if step else "/api/metrics/query"),
                    {
                        "q": query,
                        "start": start_s,
                        "end": end_s,
                        "step": step,
                    },
                )
            elif resolved_mode == "attribute_names":
                endpoint, params = "/api/v2/search/tags", {"start": start_s, "end": end_s}
            elif resolved_mode == "services":
                endpoint, params = (
                    "/api/v2/search/tag/service.name/values",
                    {"start": start_s, "end": end_s, **({"q": query} if query else {})},
                )
            elif resolved_mode == "attribute_values" and tag and QUERY_ID_RE.fullmatch(tag):
                endpoint, params = (
                    f"/api/v2/search/tag/{tag}/values",
                    {"start": start_s, "end": end_s, "q": query},
                )
            else:
                raise ToolError(
                    "INVALID_INPUT",
                    "Invalid Tempo inputs.",
                    "Use trace with trace_id, search, exceptions, diff with "
                    "trace_id+compare_trace_id, metrics with query, services, "
                    "attribute_names/tag_names, or attribute_values/tag_values with tag.",
                )
            return _limited(
                await query_backend(
                    "tempo",
                    datasource_uid,
                    datasource_name,
                    endpoint,
                    params,
                    method_override=method_override,
                    json_body=resolved_mode == "diff",
                    headers=headers,
                )
            )
        except ToolError as error:
            return _error(error)

    return mcp
