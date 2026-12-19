from __future__ import annotations

import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

import grafana_lite_mcp.server as server_module
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.server import (
    _escape_grafana_regex,
    _histogram_quantile,
    _limited,
    _loki_analysis,
    _matches_label_selectors,
    _substitute_variables,
    _validate_readonly_ds_queries,
    create_server,
)


def _config(tmp_path: Path) -> Config:
    return Config(
        url="https://grafana.example.com/",
        state_path=tmp_path / "state.json",
        session=None,
        session_cookie_name="grafana_session",
        extra_cookies=None,
        org_id=None,
        screenshot_dir=tmp_path / "shots",
        max_lookback_days=30,
        timeout_seconds=10,
        log_level="INFO",
    )


def _tool_names(mcp: Any) -> set[str]:
    return {tool.name for tool in mcp._tool_manager.list_tools()}


def _get_tool(mcp: Any, name: str) -> Any:
    tool = mcp._tool_manager.get_tool(name)
    assert tool is not None, f"Tool {name} not registered"
    return tool.fn


# ---------------------------------------------------------------------------
# 1. Modular toolsets
# ---------------------------------------------------------------------------


def test_create_server_modular_toolsets() -> None:
    mcp_subset = create_server(enabled_tools={"prometheus", "grafana_health"})
    assert _tool_names(mcp_subset) == {
        "grafana_query_prometheus",
        "grafana_prometheus_metadata",
        "grafana_health",
    }

    mcp_disabled = create_server(disabled_tools={"browser", "grafana_raw_api"})
    names_disabled = _tool_names(mcp_disabled)
    assert "grafana_dashboard_screenshot" not in names_disabled
    assert "grafana_browser_page_info" not in names_disabled
    assert "grafana_raw_api" not in names_disabled
    assert "grafana_health" in names_disabled

    mcp_no_tempo = create_server(enable_tempo=False)
    names_no_tempo = _tool_names(mcp_no_tempo)
    assert len(names_no_tempo) == 19
    assert "grafana_query_tempo" not in names_no_tempo

    with pytest.raises(ToolError) as exc_info:
        create_server(enabled_tools={"not_a_real_tool_or_category"})
    assert exc_info.value.error_code == "INVALID_INPUT"


# ---------------------------------------------------------------------------
# 2. Prometheus enhancements & GRAFANA_MAX_RESPONSE_CHARS
# ---------------------------------------------------------------------------


def test_histogram_quantile_monotonic_clamping_on_counter_reset() -> None:
    # Non-monotonic bucket (0.5 dropped to 4 after 0.1=10) should be clamped to 10.
    buckets = [(0.1, "0.1", 10.0), (0.5, "0.5", 4.0), (1.0, "1", 12.0), (math.inf, "+Inf", 12.0)]
    q50 = _histogram_quantile(buckets, 12.0, 0.5)
    assert q50 is not None
    # rank = 6.0 falls in [0, 0.1] with count 10 -> 0.06
    assert math.isclose(q50, 0.06, rel_tol=1e-6)

    q90 = _histogram_quantile(buckets, 12.0, 0.9)
    assert q90 is not None
    # rank = 10.8 falls in [0.5, 1.0] from clamped count 10 -> 12: 0.5 + (0.8 / 2.0) * 0.5 = 0.7
    assert math.isclose(q90, 0.7, rel_tol=1e-6)


@pytest.mark.asyncio
async def test_prometheus_meta_synced_for_topk_compare_and_histogram(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)

    vector_result = {
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"job": "a"}, "value": [100, "10"]},
                {"metric": {"job": "b"}, "value": [100, "30"]},
                {"metric": {"job": "c"}, "value": [100, "20"]},
            ],
        }
    }
    prior_result = {
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"job": "a"}, "value": [50, "5"]},
                {"metric": {"job": "b"}, "value": [50, "15"]},
                {"metric": {"job": "d"}, "value": [50, "7"]},
            ],
        }
    }
    hist_result = {
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"svc": "s1", "le": "0.1"}, "value": [100, "5"]},
                {"metric": {"svc": "s1", "le": "+Inf"}, "value": [100, "10"]},
                {"metric": {"svc": "s2", "le": "0.1"}, "value": [100, "2"]},
                {"metric": {"svc": "s2", "le": "+Inf"}, "value": [100, "8"]},
            ],
        }
    }

    class FakeClient:
        call_count = 0

        async def datasource(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"uid": "prom-1", "type": "prometheus"}

        async def datasource_request(
            self, uid: str, endpoint: str, params: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            if "hist" in str(params.get("query", "")):
                return hist_result
            self.call_count += 1
            if self.call_count % 2 == 0 and params.get("query") == "cmp_metric":
                return prior_result
            return vector_result

    query_prom = _get_tool(create_server(client=FakeClient()), "grafana_query_prometheus")

    topk = await query_prom(
        query="topk_metric",
        time="2026-01-01T00:00:00Z",
        result_mode="topk_series",
        topk_limit=2,
        max_series=10,
    )
    assert topk["meta"]["returned_series_count"] == 2
    assert topk["meta"]["dropped_series_count"] == 1
    assert topk["meta"]["truncated"] is True

    cmp_res = await query_prom(
        query="cmp_metric",
        time="2026-01-01T00:00:00Z",
        result_mode="compare",
        compare_offset="1h",
        max_series=2,
    )
    # Union of {a, b, c} and {a, b, d} = 4 series; max_series=2 drops 2.
    assert cmp_res["meta"]["returned_series_count"] == 2
    assert cmp_res["meta"]["dropped_series_count"] == 2
    assert cmp_res["meta"]["truncated"] is True
    assert cmp_res["meta"]["comparison"]["comparison_series_count"] == 4

    hist_res = await query_prom(
        query="hist_metric",
        time="2026-01-01T00:00:00Z",
        result_mode="histogram",
        max_series=1,
    )
    assert hist_res["meta"]["truncated"] is True
    assert hist_res["meta"]["analysis"]["group_count"] == 2
    assert hist_res["meta"]["analysis"]["returned_group_count"] == 1
    assert hist_res["meta"]["analysis"]["dropped_group_count"] == 1


def test_limited_respects_max_response_chars_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFANA_MAX_RESPONSE_CHARS", "10000")
    payload = {"text": "x" * 10_500}
    capped = _limited(payload)
    assert capped["error_code"] == "TRUNCATED"
    assert capped["truncated"] is True

    monkeypatch.setenv("GRAFANA_MAX_RESPONSE_CHARS", "20000")
    uncapped = _limited(payload)
    assert uncapped["truncated"] is False
    assert uncapped["data"] == payload


# ---------------------------------------------------------------------------
# 3. Loki enhancements
# ---------------------------------------------------------------------------


def test_loki_logfmt_quoted_values_and_common_labels_hoisting() -> None:
    begin = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    finish = datetime(2026, 1, 1, 1, 0, tzinfo=UTC)
    result = {
        "data": {
            "resultType": "streams",
            "result": [
                {
                    "stream": {"app": "api", "env": "prod", "pod": "p1"},
                    "values": [["1", 'msg="hello \\"world\\" ok" svc=auth status=500']],
                },
                {
                    "stream": {"app": "api", "env": "prod", "pod": "p2"},
                    "values": [["2", "msg='single quoted' status=200"]],
                },
            ],
        }
    }
    analyzed = _loki_analysis(result, "sample", begin, finish, None, limit=10)
    assert analyzed["common_labels"] == {"app": "api", "env": "prod"}
    assert analyzed["streams"][0]["stream"] == {"pod": "p1"}
    assert analyzed["streams"][1]["stream"] == {"pod": "p2"}
    assert analyzed["streams"][0]["values"][0][1] == {
        "msg": 'hello "world" ok',
        "svc": "auth",
        "status": "500",
    }
    assert analyzed["streams"][1]["values"][0][1] == {
        "msg": "single quoted",
        "status": "200",
    }


@pytest.mark.asyncio
async def test_loki_rejects_empty_selector_and_flags_limit_reached(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)

    class FakeClient:
        async def datasource(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"uid": "loki-1", "type": "loki"}

        async def datasource_request(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {
                "data": {
                    "resultType": "streams",
                    "result": [
                        {
                            "stream": {"app": "api"},
                            "values": [["1000", "line 1"], ["2000", "line 2"]],
                        }
                    ],
                }
            }

    query_loki = _get_tool(create_server(client=FakeClient()), "grafana_query_loki")

    err = await query_loki(query="{}")
    assert err["error_code"] == "INVALID_INPUT"

    count_res = await query_loki(query='{app="api"}', result_mode="count", limit=2)
    assert count_res["meta"]["truncated"] is True
    assert count_res["meta"]["limit_reached"] is True
    assert count_res["data"]["limit_reached"] is True
    assert "warning" in count_res["data"]

    rate_res = await query_loki(query='{app="api"}', result_mode="rate", limit=2)
    assert rate_res["meta"]["truncated"] is True
    assert rate_res["meta"]["limit_reached"] is True
    assert rate_res["data"]["limit_reached"] is True
    assert "warning" in rate_res["data"]


# ---------------------------------------------------------------------------
# 4. Template formatters & grafana_run_panel_query
# ---------------------------------------------------------------------------


def test_escape_grafana_regex_and_variable_formatters() -> None:
    assert _escape_grafana_regex(".*") == ".*"
    assert _escape_grafana_regex("api-prod.v1") == r"api-prod\.v1"

    multi = {"v": ["a-b", "c.d", "it's", 'say "hi"']}
    assert _substitute_variables("${v:raw}", multi) == 'a-b,c.d,it\'s,say "hi"'
    assert _substitute_variables("${v:json}", multi) == '["a-b", "c.d", "it\'s", "say \\"hi\\""]'
    assert _substitute_variables("${v:csv}", multi) == 'a-b,c.d,it\'s,say "hi"'
    assert _substitute_variables("${v:singlequote}", {"v": ["a", "it's"]}) == "'a','it\\'s'"
    assert _substitute_variables("${v:doublequote}", {"v": ["a", 'x"y']}) == '"a","x\\"y"'
    assert _substitute_variables("${v:sqlstring}", {"v": ["a", "it's"]}) == "'a','it''s'"
    assert _substitute_variables("${v:percentencode}", {"v": ["a/b", "c d"]}) == "a%2Fb%2Cc%20d"
    assert _substitute_variables("${v:pipe}", {"v": ["a", "b"]}) == "a|b"
    assert _substitute_variables("${v:regex}", {"v": ["api-1.x", ".*"]}) == r"(api-1\.x|.*)"
    assert _escape_grafana_regex("api/v1") == "api/v1"
    assert (
        _substitute_variables(
            'up{instance=~"$instance"}',
            {"instance": ["10.0.0.1:9100", "10.0.0.2:9100"]},
        )
        == r'up{instance=~"(10\\.0\\.0\\.1:9100|10\\.0\\.0\\.2:9100)"}'
    )
    assert (
        _substitute_variables(
            "up{instance=~`$instance`}",
            {"instance": ["10.0.0.1:9100", "10.0.0.2:9100"]},
        )
        == r"up{instance=~`(10\.0\.0\.1:9100|10\.0\.0\.2:9100)`}"
    )
    assert (
        _substitute_variables(
            'job=~"prefix-${job:regex}"',
            {"job": ["a.1", "b.2"]},
        )
        == r'job=~"prefix-(a\\.1|b\\.2)"'
    )
    assert _substitute_variables("${v:glob}", {"v": ["a", "b"]}) == "{a,b}"
    assert _substitute_variables("${v:text}", {"v": ["a", "b"]}) == "a + b"


@pytest.mark.asyncio
async def test_run_panel_query_macros_instant_only_and_generic_batch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)

    prom_calls: list[tuple[str, dict[str, Any]]] = []
    ds_batch_calls: list[list[dict[str, Any]]] = []

    dashboard = {
        "dashboard": {
            "schemaVersion": 40,
            "panels": [
                {
                    "id": 1,
                    "title": "Prom instant",
                    "type": "stat",
                    "datasource": {"uid": "prom-1", "type": "prometheus"},
                    "targets": [
                        {
                            "refId": "A",
                            "expr": 'rate(req[$__rate_interval]) + "$__auto:$__from:$__to"',
                            "instant": True,
                            "range": False,
                        }
                    ],
                },
                {
                    "id": 2,
                    "title": "Generic SQL batch",
                    "type": "table",
                    "datasource": {"uid": "pg-1", "type": "postgres"},
                    "targets": [
                        {"refId": "A", "rawSql": "SELECT 1"},
                        {"refId": "B", "rawSql": "SELECT 2"},
                    ],
                },
            ],
        }
    }

    class FakeClient:
        async def request(self, method: str, path: str, **kwargs: Any) -> Any:
            return dashboard

        async def datasource(self, uid: str | None, *args: Any, **kwargs: Any) -> dict[str, Any]:
            if uid == "prom-1":
                return {"uid": "prom-1", "type": "prometheus", "jsonData": {"timeInterval": "30s"}}
            return {"uid": "pg-1", "type": "postgres"}

        async def datasource_request(
            self, uid: str, endpoint: str, params: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            prom_calls.append((endpoint, params))
            return {"data": {"resultType": "vector", "result": []}}

        async def query_ds(
            self, queries: list[dict[str, Any]], from_ms: int, to_ms: int, **kwargs: Any
        ) -> dict[str, Any]:
            ds_batch_calls.append(queries)
            return {"results": {"A": {"frames": [1]}, "B": {"frames": [2]}}}

    run_panel = _get_tool(create_server(client=FakeClient()), "grafana_run_panel_query")

    p1 = await run_panel(
        dashboard_uid="dash-1",
        panel_id=1,
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T01:00:00Z",
        step=20,
    )
    assert prom_calls and prom_calls[0][0] == "/api/v1/query"
    # scrape=30s, step=20s => rate_interval = max(20+30, 4*30) = 120s
    from_ms = int(datetime(2026, 1, 1, 0, 0, tzinfo=UTC).timestamp() * 1000)
    to_ms = int(datetime(2026, 1, 1, 1, 0, tzinfo=UTC).timestamp() * 1000)
    assert f'rate(req[120s]) + "20s:{from_ms}:{to_ms}"' == p1["targets"][0]["expr"]

    p2 = await run_panel(
        dashboard_uid="dash-1",
        panel_id=2,
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T01:00:00Z",
    )
    assert len(ds_batch_calls) == 1
    assert [q["refId"] for q in ds_batch_calls[0]] == ["A", "B"]
    assert [t["refId"] for t in p2["targets"]] == ["A", "B"]


# ---------------------------------------------------------------------------
# 5. Alerting
# ---------------------------------------------------------------------------


def test_matches_label_selectors_and_invalid_regex() -> None:
    labels = {"env": "prod", "team": "core-1"}
    assert _matches_label_selectors(labels, ["env=prod", "team!=sec"]) is True
    assert _matches_label_selectors(labels, ["env=~pr.*", "team!~edge-.*"]) is True
    # Missing label evaluates to "" for regex matching and is absent for =/!= checks
    assert _matches_label_selectors(labels, ["missing=~^$"]) is True
    assert _matches_label_selectors(labels, ["missing!~^$"]) is False
    assert _matches_label_selectors(labels, ["missing=foo"]) is False
    assert _matches_label_selectors(labels, ["missing!=foo"]) is True

    with pytest.raises(ToolError) as exc_info:
        _matches_label_selectors(labels, ["env=~[unclosed"])
    assert exc_info.value.error_code == "INVALID_INPUT"


@pytest.mark.asyncio
async def test_alerting_ruler_warnings_instances_and_notification_groups() -> None:
    class FakeClient:
        async def request(self, method: str, path: str, **kwargs: Any) -> Any:
            if path == "/api/prometheus/grafana/api/v1/rules":
                raise ToolError("UPSTREAM_ERROR", "ruler down", "retry")
            if path == "/api/v1/provisioning/alert-rules":
                return [{"uid": "r1", "title": "HighCPU", "labels": {"env": "prod"}}]
            if path == "/api/v1/provisioning/alert-rules/r1":
                return {"uid": "r1", "title": "HighCPU"}
            if path == "/api/prometheus/grafana/api/v1/alerts":
                return {
                    "data": {
                        "alerts": [
                            {"state": "firing", "labels": {"env": "prod", "svc": "api"}},
                            {"state": "pending", "labels": {"env": "prod", "svc": "db"}},
                            {"state": "firing", "labels": {"env": "dev", "svc": "api"}},
                        ]
                    }
                }
            if path == "/api/alertmanager/grafana/api/v2/alerts/groups":
                return [{"labels": {"team": "core"}, "alerts": [{"fingerprint": "abc"}]}]
            raise AssertionError(f"Unexpected path: {path}")

    alerting = _get_tool(create_server(client=FakeClient()), "grafana_alerting")

    rules = await alerting(mode="rules")
    assert rules["warnings"]
    assert len(rules["items"]) == 1

    rule = await alerting(mode="rule", rule_uid="r1")
    assert rule["warnings"]
    assert rule["items"][0]["uid"] == "r1"

    instances = await alerting(mode="instances", state="firing", label_selectors=["env=prod"])
    assert instances["items"] == [{"state": "firing", "labels": {"env": "prod", "svc": "api"}}]

    groups = await alerting(mode="notification_groups")
    assert groups["items"] == [{"labels": {"team": "core"}, "alerts": [{"fingerprint": "abc"}]}]


# ---------------------------------------------------------------------------
# 6. Search / Folders / Datasources / User / Screenshot / Raw API
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_search_folders_datasources_user_and_raw_api() -> None:
    calls: list[tuple[str, str, dict[str, Any]]] = []

    class FakeClient:
        async def datasources(self, org_id: str | None = None) -> list[dict[str, Any]]:
            calls.append(("datasources", "", {"org_id": org_id}))
            return [{"uid": "ds-1", "name": "Prom", "type": "prometheus"}]

        async def request(self, method: str, path: str, **kwargs: Any) -> Any:
            calls.append((method, path, kwargs))
            if path == "/api/folders":
                parent = (kwargs.get("query") or {}).get("parentUid")
                if not parent:
                    return [
                        {"uid": "f-root", "title": "Platform"},
                        {"uid": "f-other", "title": "Billing"},
                    ]
                if parent == "f-root":
                    return [{"uid": "f-child", "title": "API"}]
                return []
            if path == "/api/search":
                return [{"uid": "d1"}, {"uid": "d2"}, {"uid": "d3"}]
            if path == "/api/datasources/uid/ds-1/health":
                return {"status": "OK"}
            if path == "/api/user":
                return {"id": 1, "login": "alice", "name": "Alice", "email": "a@x.com", "orgId": 2}
            if path == "/api/access-control/user/permissions":
                return {"dashboards:read": ["*"]}
            if path == "/api/org":
                return {"id": 7, "name": "Org 7"}
            raise AssertionError(f"Unexpected call: {method} {path}")

    mcp = create_server(client=FakeClient())

    search = await _get_tool(mcp, "grafana_search_dashboards")(
        folder_path="Platform/API", page=1, limit=2
    )
    assert search["has_more"] is True
    assert len(search["items"]) == 2
    search_call = next(c for c in calls if c[1] == "/api/search")
    assert search_call[2]["query"]["folderUIDs"] == ["f-child"]
    assert search_call[2]["query"]["limit"] == 3
    assert search_call[2]["query"]["page"] == 1

    folders = await _get_tool(mcp, "grafana_folders")(mode="list", query="bill")
    assert folders["items"] == [{"uid": "f-other", "title": "Billing"}]

    ds_res = await _get_tool(mcp, "grafana_list_datasources")(check_health=True, org_id=7)
    assert ds_res["items"][0]["health"] == {"status": "OK"}
    health_call = next(c for c in calls if c[1] == "/api/datasources/uid/ds-1/health")
    assert health_call[2]["org_id"] == "7"

    user_res = await _get_tool(mcp, "grafana_current_user")(include_permissions=True)
    assert user_res["permissions"] == {"dashboards:read": ["*"]}

    raw_res = await _get_tool(mcp, "grafana_raw_api")(path="/api/org", org_id=7)
    assert raw_res["data"] == {"id": 7, "name": "Org 7"}
    org_call = next(c for c in calls if c[1] == "/api/org")
    assert org_call[2]["org_id"] == "7"


@pytest.mark.asyncio
async def test_dashboard_screenshot_server_render_and_playwright_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)
    pw_mock = AsyncMock(return_value={"path": str(tmp_path / "pw.png"), "url": "https://x"})
    monkeypatch.setattr(server_module, "screenshot", pw_mock)

    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    mode = "png"

    class FakeClient:
        async def request_bytes(self, *args: Any, **kwargs: Any) -> tuple[bytes, str]:
            if mode == "png":
                return png_bytes, "image/png"
            if mode == "not_found":
                raise ToolError("NOT_FOUND", "no renderer", "install image renderer")
            return b"<html>not a png</html>", "text/html"

    shot = _get_tool(create_server(client=FakeClient()), "grafana_dashboard_screenshot")

    res_png = await shot(dashboard_uid="dash-1", output_name="out.png")
    assert res_png["source"] == "server_render"
    assert Path(res_png["path"]).read_bytes() == png_bytes
    assert pw_mock.await_count == 0

    mode = "not_found"
    res_nf = await shot(dashboard_uid="dash-1")
    assert res_nf["source"] == "playwright"
    assert pw_mock.await_count == 1

    mode = "html"
    res_html = await shot(dashboard_uid="dash-1")
    assert res_html["source"] == "playwright"
    assert pw_mock.await_count == 2


# ---------------------------------------------------------------------------
# 7. Tempo
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tempo_format_exceptions_and_diff(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)
    calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

    class FakeClient:
        async def datasource(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"uid": "tempo-1", "type": "tempo"}

        async def datasource_request(
            self, uid: str, endpoint: str, params: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            calls.append((endpoint, params, kwargs))
            return {"ok": True}

    tempo = _get_tool(create_server(client=FakeClient()), "grafana_query_tempo")

    await tempo(mode="search", query='{service.name="api"}', format="auto")
    assert calls[-1][2]["headers"] == {"Accept": "application/vnd.grafana.llm, application/json"}

    await tempo(mode="search", query='{service.name="api"}', format="json")
    assert "headers" not in calls[-1][2]

    await tempo(mode="exceptions", query="checkout")
    assert calls[-1][0] == "/api/search"
    assert 'event:name = "exception"' in calls[-1][1]["q"]
    assert 'resource.service.name = "checkout"' in calls[-1][1]["q"]

    await tempo(mode="exceptions", query='api"test\\1')
    assert r'resource.service.name = "api\"test\\1"' in calls[-1][1]["q"]

    await tempo(mode="diff", trace_id="abc123", compare_trace_id="def456")
    assert calls[-1][0] == "/api/v2/traces/diff"
    assert calls[-1][2]["method"] == "POST"
    assert calls[-1][2]["json_body"] is True
    assert calls[-1][1] == {
        "base": {"traceId": "abc123"},
        "compare": {"traceId": "def456"},
    }

    await tempo(
        mode="diff",
        trace_id="abc123",
        compare_trace_id="def456",
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T01:00:00Z",
    )
    assert calls[-1][1]["base"]["traceId"] == "abc123"
    assert calls[-1][1]["compare"]["traceId"] == "def456"
    assert "start" in calls[-1][1]["base"]
    assert "end" in calls[-1][1]["base"]
    assert calls[-1][1]["base"]["start"] == calls[-1][1]["compare"]["start"]
    assert calls[-1][1]["base"]["end"] == calls[-1][1]["compare"]["end"]

    bad_diff = await tempo(mode="diff", trace_id="abc123")
    assert bad_diff["error_code"] == "INVALID_INPUT"


# ---------------------------------------------------------------------------
# 8. grafana_query_datasource
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_query_datasource_schema_query_and_readonly_guards(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)
    ds_calls: list[dict[str, Any]] = []

    class FakeClient:
        async def datasource(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"uid": "pg-1", "name": "Main PG", "type": "postgres"}

        async def query_ds(self, **kwargs: Any) -> dict[str, Any]:
            ds_calls.append(kwargs)
            return {"results": {"Q1": {"frames": []}}}

    qds = _get_tool(create_server(client=FakeClient()), "grafana_query_datasource")

    schema = await qds(mode="schema", datasource_uid="pg-1")
    assert schema["datasource"]["uid"] == "pg-1"
    assert "fields" in schema

    ok = await qds(
        mode="query",
        datasource_uid="pg-1",
        query={"rawSql": "SELECT 1"},
        org_id=5,
    )
    assert ok["truncated"] is False
    assert ds_calls[0]["org_id"] == "5"
    assert ds_calls[0]["queries"][0]["datasource"] == {"uid": "pg-1", "type": "postgres"}

    for verb in ("DELETE", "DROP", "INSERT", "UPDATE", "ALTER"):
        res = await qds(
            mode="query",
            datasource_uid="pg-1",
            query={"rawSql": f"{verb} FROM users"},
        )
        assert res["error_code"] == "FORBIDDEN"

    bad_method = await qds(
        mode="query",
        datasource_uid="pg-1",
        query={"method": "POST", "url": "/data"},
    )
    assert bad_method["error_code"] == "FORBIDDEN"

    bad_nested_method = await qds(
        mode="query",
        datasource_uid="pg-1",
        query={"url_options": {"method": "DELETE"}},
    )
    assert bad_nested_method["error_code"] == "FORBIDDEN"


def test_validate_readonly_ds_queries_sql_bypasses_and_non_sql_allowlist() -> None:
    rejected = [
        {"rawSql": "SELECT '--'; DELETE FROM records;"},
        {"rawSql": "SELECT 1 INTO unexpected_table"},
        {"rawSql": "SELECT * INTO OUTFILE '/tmp/x' FROM users"},
        {"rawSQL": "DROP TABLE users"},
        {"queryText": "DELETE FROM t"},
        {"rawSql": "RENAME TABLE a TO b"},
        {"rawSql": "KILL QUERY 1"},
        {"rawSql": "LOAD DATA INFILE '/x' INTO TABLE t"},
        {"rawSql": "COMMENT ON TABLE u IS 'x'"},
        {"rawSql": "EXPLAIN ANALYZE SELECT 1"},
        {"rawSql": "EXPLAIN DELETE FROM t"},
        {"rawSql": "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d"},
        {"rawSql": "SELECT * FROM t FOR SHARE"},
        {"rawSql": "SELECT 1 # 1; DROP TABLE users"},
        {
            "rawSql": (
                "WITH a AS (SELECT 1 # 1), d AS (DELETE FROM users RETURNING *) SELECT * FROM d"
            )
        },
        {"rawSql": r"SELECT '\'; DROP TABLE users; -- '"},
        {"rawSql": r"SELECT '\''; DROP TABLE users; -- '"},
        {"rawSql": r"SELECT '\\'; DROP TABLE users; -- '"},
        {"rawSql": "SELECT * /*!50000 INTO OUTFILE '/tmp/x' */ FROM users"},
        {"rawSql": "SELECT 1 /*!50000 ; DROP TABLE users */"},
        {"rawSql": "SELECT 1 /* /* */ ; DROP TABLE users -- */"},
        {"Method": "POST", "url": "/data"},
        {"url_options": {"Method": "DELETE"}},
        {"URL_OPTIONS": {"method": "POST"}},
        {"type": "graphql", "url": "/graphql"},
    ]
    for query in rejected:
        with pytest.raises(ToolError) as exc_info:
            _validate_readonly_ds_queries([query], datasource_type="postgres")
        assert exc_info.value.error_code == "FORBIDDEN", query

    _validate_readonly_ds_queries([{"rawSql": "SELECT replace(host, '.', '_') FROM t"}])
    _validate_readonly_ds_queries([{"rawSql": "SELECT '-- ok' FROM t"}])
    _validate_readonly_ds_queries([{"rawSql": "SELECT 'it''s ok', '^/api/\\d+' FROM t"}])
    _validate_readonly_ds_queries(
        [{"query": '{app="api"} |= "failed to update"'}],
        datasource_type="loki",
    )
    _validate_readonly_ds_queries(
        [{"query": "message:delete AND level:error"}],
        datasource_type="elasticsearch",
    )


@pytest.mark.asyncio
async def test_run_panel_query_blocks_sql_and_http_injection_via_variables(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)

    ds_calls: list[list[dict[str, Any]]] = []
    dashboard = {
        "dashboard": {
            "schemaVersion": 40,
            "panels": [
                {
                    "id": 10,
                    "title": "SQL Panel",
                    "type": "table",
                    "datasource": {"uid": "pg-1", "type": "postgres"},
                    "targets": [
                        {"refId": "A", "rawSql": "SELECT * FROM events WHERE env = '$env'"},
                        {
                            "refId": "B",
                            "datasource": {"type": "__expr__", "uid": "__expr__"},
                            "expression": "$A",
                        },
                    ],
                },
                {
                    "id": 11,
                    "title": "Infinity Panel",
                    "type": "table",
                    "datasource": {"uid": "inf-1", "type": "yesoreyeram-infinity-datasource"},
                    "targets": [
                        {"refId": "A", "url": "/items", "url_options": {"Method": "$method"}},
                    ],
                },
            ],
        }
    }

    class FakeClient:
        async def request(self, method: str, path: str, **kwargs: Any) -> Any:
            return dashboard

        async def datasource(
            self, uid: str | None = None, name: str | None = None, expected_type: str | None = None
        ) -> dict[str, Any]:
            if uid == "inf-1":
                return {"uid": "inf-1", "name": "Inf", "type": "yesoreyeram-infinity-datasource"}
            return {"uid": "pg-1", "name": "PG", "type": "postgres"}

        async def query_ds(self, **kwargs: Any) -> dict[str, Any]:
            ds_calls.append(kwargs["queries"])
            return {"results": {}}

    run_panel = _get_tool(create_server(client=FakeClient()), "grafana_run_panel_query")
    sql_res = await run_panel(
        dashboard_uid="dash-1",
        panel_id=10,
        variables={"env": "prod'; DROP TABLE events; --"},
    )
    assert ds_calls == []
    assert all(t["error"]["error_code"] == "FORBIDDEN" for t in sql_res["targets"])

    http_res = await run_panel(
        dashboard_uid="dash-1",
        panel_id=11,
        variables={"method": "POST"},
    )
    assert ds_calls == []
    assert http_res["targets"][0]["error"]["error_code"] == "FORBIDDEN"


@pytest.mark.asyncio
async def test_run_panel_query_generic_batch_partial_failure_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: cfg)

    calls: list[list[str]] = []
    dashboard = {
        "dashboard": {
            "schemaVersion": 40,
            "panels": [
                {
                    "id": 2,
                    "title": "Generic SQL batch",
                    "type": "table",
                    "datasource": {"uid": "pg-1", "type": "postgres"},
                    "targets": [
                        {"refId": "A", "rawSql": "SELECT 1"},
                        {"refId": "B", "rawSql": "SELECT broken"},
                    ],
                }
            ],
        }
    }

    class FakeClient:
        async def request(self, method: str, path: str, **kwargs: Any) -> Any:
            return dashboard

        async def datasource(self, uid: str | None, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"uid": "pg-1", "type": "postgres"}

        async def query_ds(
            self, queries: list[dict[str, Any]], from_ms: int, to_ms: int, **kwargs: Any
        ) -> dict[str, Any]:
            refs = [str(q["refId"]) for q in queries]
            calls.append(refs)
            if len(refs) > 1:
                raise ToolError("UPSTREAM_ERROR", "batch failed", "retry individually")
            if refs == ["A"]:
                return {"results": {"A": {"frames": [1]}}}
            raise ToolError("UPSTREAM_ERROR", "query B failed", "fix SQL")

    run_panel = _get_tool(create_server(client=FakeClient()), "grafana_run_panel_query")
    res = await run_panel(
        dashboard_uid="dash-1",
        panel_id=2,
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T01:00:00Z",
    )

    assert calls[0] == ["A", "B"]
    assert sorted(calls[1:]) == [["A"], ["B"]]
    by_ref = {t["refId"]: t for t in res["targets"]}
    assert by_ref["A"]["result"]["data"] == {"frames": [1]}
    assert by_ref["B"]["error"]["error_code"] == "UPSTREAM_ERROR"


@pytest.mark.asyncio
async def test_alerting_instances_state_matching_grafana_managed_states() -> None:
    alerts = [
        {"state": "Alerting", "labels": {"name": "a1"}},
        {"state": "Alerting (NoData)", "labels": {"name": "a2"}},
        {"state": "Normal", "labels": {"name": "n1"}},
        {"state": "NoData", "labels": {"name": "nd1"}},
    ]

    class FakeClient:
        async def request(self, method: str, path: str, **kwargs: Any) -> Any:
            if path == "/api/prometheus/grafana/api/v1/alerts":
                return {"data": {"alerts": alerts}}
            raise AssertionError(f"Unexpected path: {path}")

    alerting = _get_tool(create_server(client=FakeClient()), "grafana_alerting")

    firing = await alerting(mode="instances", state="firing")
    assert [a["state"] for a in firing["items"]] == ["Alerting", "Alerting (NoData)"]

    inactive = await alerting(mode="instances", state="inactive")
    assert [a["state"] for a in inactive["items"]] == ["Normal"]
