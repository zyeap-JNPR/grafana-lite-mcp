from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

import grafana_lite_mcp.server as server_module
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.server import (
    _automatic_step,
    _bound_prometheus_result,
    _bounded_comparison,
    _compare_prometheus,
    _histogram_analysis,
    _loki_analysis,
    _loki_sample,
    _prometheus_analysis,
    _prometheus_counts,
    _query_meta,
    _reduce_prometheus,
    create_server,
)

_METADATA_CASES = (
    ("grafana_prometheus_metadata", "prom", "/api/v1/label/app/values"),
    ("grafana_loki_metadata", "loki", "/loki/api/v1/label/app/values"),
)
_INVALID_METADATA_LABELS = (
    "../../../../api/admin/settings",
    "/api/admin/settings",
    "%2e%2e%2fapi/admin/settings",
    "",
    " \t ",
)


def _metadata_config(tmp_path: Path) -> Config:
    return Config(
        "https://grafana.example.com/",
        tmp_path / "state.json",
        "session",
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )


def test_prometheus_reduction_and_metadata() -> None:
    result = {
        "data": {
            "resultType": "matrix",
            "result": [{"metric": {"job": "web"}, "values": [[1, "2"], [2, "4"]]}],
        },
        "warnings": ["partial"],
    }
    assert _reduce_prometheus(result, "avg") == {
        "data": [{"metric": {"job": "web"}, "value": 3.0, "samples": 2, "state": "value"}],
        "reduction": "avg",
    }
    meta = _query_meta(
        result,
        datetime(2026, 1, 1, tzinfo=UTC),
        datetime(2026, 1, 2, tzinfo=UTC),
        60,
        query_type="range",
        elapsed_ms=12,
    )
    assert meta["series_count"] == 1
    assert meta["source_series_count"] == 1
    assert meta["truncated"] is False
    assert meta["point_count"] == 2
    assert meta["warnings"] == ["partial"]
    assert meta["query_type"] == "range"
    assert meta["elapsed_ms"] == 12


def test_automatic_step_and_prometheus_analysis_modes() -> None:
    begin = datetime(2026, 1, 1, tzinfo=UTC)
    finish = datetime(2026, 1, 1, 0, 1, 1, tzinfo=UTC)
    assert _automatic_step(begin, finish, 60) == 2
    result = {
        "data": {
            "result": [
                {"metric": {"job": "web"}, "values": [[1, "2"], [2, "4"]]},
                {"metric": {"job": "slow"}, "values": [[1, "1"], [2, "3"]]},
            ]
        }
    }
    assert _prometheus_analysis(result, "change", 10)["data"][0]["change"] == 2.0
    assert [
        row["metric"]["job"] for row in _prometheus_analysis(result, "topk_series", 1)["data"]
    ] == ["web"]
    result["data"]["result"].append({"metric": {"job": "missing"}, "values": [[1, "NaN"]]})
    topk = _prometheus_analysis(result, "topk_series", 1)
    assert topk["data"][0]["metric"]["job"] == "web"
    assert topk["unranked"][0]["state"] == "non_finite"
    assert topk["ranked_series_count"] == 2
    assert topk["returned_series_count"] == 1
    assert topk["truncated"] is True


def test_vector_counts_and_explicit_missing_states() -> None:
    result = {
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"topic": "active"}, "value": [1, "7"]},
                {"metric": {"topic": "zero"}, "value": [1, "0"]},
                {"metric": {"topic": "missing"}},
                {"metric": {"topic": "nan"}, "value": [1, "NaN"]},
            ],
        }
    }
    assert _prometheus_counts(result) == (4, 3)
    rows = _prometheus_analysis(result, "compact", 10)["data"]
    assert [row["state"] for row in rows] == ["value", "zero", "missing", "non_finite"]
    reduced = _reduce_prometheus(result, "sum")["data"]
    assert reduced[2]["value"] is None
    assert reduced[2]["state"] == "missing"


def test_truncation_metadata_preserves_source_count() -> None:
    result = {
        "data": {
            "resultType": "vector",
            "result": [{"metric": {"pod": str(number)}, "value": [1, "1"]} for number in range(4)],
        }
    }
    bounded, source_count, returned_count = _bound_prometheus_result(result, 2)
    meta = _query_meta(
        bounded,
        datetime(2026, 1, 1, tzinfo=UTC),
        datetime(2026, 1, 2, tzinfo=UTC),
        None,
        query_type="instant",
        elapsed_ms=1,
        source_series_count=source_count,
        returned_series_count=returned_count,
    )
    assert source_count == 4
    assert returned_count == 2
    assert meta["dropped_series_count"] == 2
    assert meta["truncated"] is True
    assert _bound_prometheus_result({"status": "success"}, 2) == (
        {"status": "success"},
        0,
        0,
    )


def test_true_window_comparison_preserves_missing_and_zero() -> None:
    current = {
        "data": {
            "result": [
                {"metric": {"topic": "surge"}, "value": [2, "300"]},
                {"metric": {"topic": "new"}, "value": [2, "0"]},
            ]
        }
    }
    prior = {
        "data": {
            "result": [
                {"metric": {"topic": "surge"}, "value": [1, "100"]},
                {"metric": {"topic": "gone"}, "value": [1, "25"]},
            ]
        }
    }
    rows = {row["metric"]["topic"]: row for row in _compare_prometheus(current, prior)["data"]}
    assert rows["surge"]["percent_change"] == 200
    assert rows["new"]["current_state"] == "zero"
    assert rows["new"]["prior_state"] == "missing"
    assert rows["gone"]["current_state"] == "missing"
    bounded, source_count = _bounded_comparison(current, prior, 2)
    assert source_count == 3
    assert len(bounded["data"]) == 2


def test_histogram_validates_buckets_and_calculates_boundary_share() -> None:
    result = {
        "data": {
            "result": [
                {
                    "metric": {"provider": "gcp", "le": "1000.0"},
                    "value": [1, "85"],
                },
                {
                    "metric": {"provider": "gcp", "le": "+Inf"},
                    "value": [1, "100"],
                },
            ]
        }
    }
    row = _histogram_analysis(result, 1000)["data"][0]
    assert row["monotonic"] is True
    assert row["has_positive_infinity"] is True
    assert row["boundary_share_percent"] == 85


def test_histogram_quantile_interpolates_within_bucket() -> None:
    result = {
        "data": {
            "result": [
                {"metric": {"le": "100"}, "value": [1, "50"]},
                {"metric": {"le": "500"}, "value": [1, "90"]},
                {"metric": {"le": "+Inf"}, "value": [1, "100"]},
            ]
        }
    }
    row = _histogram_analysis(result, None, [0.5, 0.95])["data"][0]
    assert row["quantiles"]["p50"] == 100.0
    assert row["quantiles"]["p95"] == 500.0


@pytest.mark.asyncio
async def test_named_query_plan_supports_more_than_ten_and_true_compare(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class FakeClient:
        async def datasource(
            self, datasource_uid: str | None, datasource_name: str | None, expected: object
        ) -> dict[str, Any]:
            del datasource_uid, datasource_name, expected
            return {"uid": "prom", "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str,
            deadline: float,
        ) -> dict[str, Any]:
            del uid, endpoint, method, deadline
            value = 100 if params["time"] < datetime(2026, 9, 18, tzinfo=UTC).timestamp() else 300
            return {
                "data": {
                    "resultType": "vector",
                    "result": [{"metric": {"topic": params["query"]}, "value": [1, str(value)]}],
                }
            }

    config = Config(
        "https://grafana.example.com/",
        tmp_path / "state.json",
        "session",
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    tool = create_server()._tool_manager.get_tool("grafana_query_prometheus")
    assert tool is not None
    specs = [
        {
            "id": f"metric.current.{number}",
            "query": f"metric_{number}",
            "time": "2026-09-18T22:00:00Z",
            "result_mode": "compact",
        }
        for number in range(11)
    ]
    specs.append(
        {
            "id": "traffic.compare",
            "query": "nac_events",
            "time": "2026-09-18T22:00:00Z",
            "result_mode": "compare",
            "compare_offset": "7d",
        }
    )
    result = await tool.fn(query_specs=specs, datasource_uid="prom")
    assert result["meta"]["query_count"] == 12
    assert result["meta"]["request_count"] == 13
    comparison = next(item for item in result["results"] if item["id"] == "traffic.compare")
    assert comparison["data"]["data"][0]["percent_change"] == 200

    oversized = [
        {
            "id": f"compare.{number}",
            "query": f"metric_{number}",
            "time": "2026-09-18T22:00:00Z",
            "result_mode": "compare",
        }
        for number in range(16)
    ]
    rejected = await tool.fn(query_specs=oversized, datasource_uid="prom")
    assert rejected["error_code"] == "INVALID_INPUT"
    assert "too many requests" in rejected["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "datasource_uid", "expected_endpoint"),
    _METADATA_CASES,
)
async def test_metadata_label_values_accept_valid_label(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    tool_name: str,
    datasource_uid: str,
    expected_endpoint: str,
) -> None:
    endpoints: list[str] = []

    class FakeClient:
        async def datasource(
            self, datasource_uid: str | None, datasource_name: str | None, expected: object
        ) -> dict[str, Any]:
            del datasource_uid, datasource_name, expected
            return {"uid": "datasource", "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str,
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del uid, params, method, deadline
            endpoints.append(endpoint)
            return {"data": ["app"]}

    config = _metadata_config(tmp_path)
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    tool = create_server()._tool_manager.get_tool(tool_name)
    assert tool is not None
    result = await tool.fn(
        mode="label_values",
        label="app",
        datasource_uid=datasource_uid,
    )
    assert endpoints == [expected_endpoint]
    assert {key: value for key, value in result.items() if key != "meta"} == {
        "items": ["app"],
        "page": 1,
        "limit": 200,
        "has_more": False,
    }
    if tool_name == "grafana_prometheus_metadata":
        assert result["meta"]["completeness"] == "complete"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_name", "datasource_uid", "_expected_endpoint"),
    _METADATA_CASES,
)
@pytest.mark.parametrize("label", _INVALID_METADATA_LABELS)
async def test_metadata_label_values_reject_unsafe_labels_without_upstream_requests(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    tool_name: str,
    datasource_uid: str,
    _expected_endpoint: str,
    label: str,
) -> None:
    del _expected_endpoint
    calls: list[str] = []

    class FakeClient:
        async def datasource(
            self, datasource_uid: str | None, datasource_name: str | None, expected: object
        ) -> dict[str, Any]:
            del datasource_uid, datasource_name, expected
            calls.append("datasource")
            raise AssertionError("upstream request must not be made")

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str,
            deadline: float,
        ) -> dict[str, Any]:
            del uid, endpoint, params, method, deadline
            calls.append("datasource_request")
            raise AssertionError("upstream request must not be made")

    config = _metadata_config(tmp_path)
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    tool = create_server()._tool_manager.get_tool(tool_name)
    assert tool is not None
    result = await tool.fn(
        mode="label_values",
        label=label,
        datasource_uid=datasource_uid,
    )
    assert result["error_code"] == "INVALID_INPUT"
    assert calls == []


@pytest.mark.asyncio
async def test_build_dashboard_link_omits_empty_parameters(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = Config(
        "https://grafana.example.com/",
        tmp_path / "state.json",
        "session",
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    tool = create_server()._tool_manager.get_tool("grafana_build_link")
    assert tool is not None

    clean = await tool.fn(kind="dashboard", dashboard_uid="abc")
    assert clean["url"] == "https://grafana.example.com/d/abc/"
    assert "None" not in clean["url"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "kwargs", "expected_path", "expected_params"),
    [
        (
            "dashboard",
            {
                "dashboard_uid": "abc",
                "from_time": "now-6h",
                "to_time": "now",
                "variables": {"cluster": "prod"},
            },
            "/d/abc/",
            {"from": ["now-6h"], "to": ["now"], "var-cluster": ["prod"]},
        ),
        (
            "panel",
            {
                "dashboard_uid": "abc",
                "panel_id": 7,
                "from_time": "now-1h",
                "to_time": "now",
                "variables": {"region": "us/east"},
            },
            "/d/abc/",
            {
                "from": ["now-1h"],
                "to": ["now"],
                "var-region": ["us/east"],
                "viewPanel": ["7"],
            },
        ),
        (
            "explore",
            {
                "datasource_uid": "prom",
                "query": "up",
                "query_language": "promql",
                "from_time": "now-30m",
                "to_time": "now",
                "variables": {"team": "ops"},
            },
            "/explore",
            {"from": ["now-30m"], "to": ["now"], "var-team": ["ops"]},
        ),
    ],
)
async def test_build_links_keep_supplied_parameters(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    kind: str,
    kwargs: dict[str, Any],
    expected_path: str,
    expected_params: dict[str, list[str]],
) -> None:
    config = _metadata_config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    tool = create_server()._tool_manager.get_tool("grafana_build_link")
    assert tool is not None

    result = await tool.fn(kind=kind, **kwargs)
    url = result["url"]
    parsed = urlsplit(url)
    params = parse_qs(parsed.query)

    assert "None" not in url
    assert parsed.path == expected_path
    assert {key: value for key, value in params.items() if key != "left"} == expected_params
    if kind == "explore":
        assert json.loads(params["left"][0]) == {
            "datasource": "prom",
            "queries": [{"expr": "up", "queryType": "promql"}],
        }


@pytest.mark.asyncio
async def test_browser_page_info_passes_max_links(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captured: dict[str, Any] = {}

    async def fake_page_info(
        config: Config, path: str, include_text: bool, max_links: int
    ) -> dict[str, object]:
        captured.update(
            {
                "config": config,
                "path": path,
                "include_text": include_text,
                "max_links": max_links,
            }
        )
        return {"links": []}

    config = _metadata_config(tmp_path)
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    monkeypatch.setattr(server_module, "page_info", fake_page_info)
    tool = create_server()._tool_manager.get_tool("grafana_browser_page_info")
    assert tool is not None

    result = await tool.fn(path="/d/abc", include_text=True, max_links=3)

    assert result == {"links": []}
    assert captured == {
        "config": config,
        "path": "/d/abc",
        "include_text": True,
        "max_links": 3,
    }


def test_loki_analysis_modes() -> None:
    result = {
        "data": {
            "result": [
                {"stream": {"app": "api"}, "values": [["1", "level=error broken"], ["2", "ok"]]},
                {"stream": {"app": "web"}, "values": [["3", "panic now"]]},
            ]
        }
    }
    begin = datetime(2026, 1, 1, tzinfo=UTC)
    finish = datetime(2026, 1, 1, 0, 0, 2, tzinfo=UTC)
    assert _loki_analysis(result, "count_by_labels", begin, finish, ["app"])["groups"][0] == {
        "labels": {"app": "api"},
        "line_count": 2,
    }
    assert len(_loki_analysis(result, "sample_errors", begin, finish, None)["samples"]) == 2
    assert _loki_analysis(result, "rate", begin, finish, None)["lines_per_second"] == 1.5


def test_loki_sample_parses_json_and_logfmt() -> None:
    assert _loki_sample('{"status":500}') == {"status": 500}
    assert _loki_sample("status=500 receiver=webhook") == {
        "status": "500",
        "receiver": "webhook",
    }


def test_loki_analysis_supports_metric_matrix_and_vector_results() -> None:
    matrix_result = {
        "data": {
            "resultType": "matrix",
            "result": [
                {
                    "metric": {"app": "api", "env": "prod"},
                    "values": [[1700000000, "2"], [1700000060, "6"]],
                }
            ],
        }
    }
    begin = datetime(2026, 1, 1, tzinfo=UTC)
    finish = datetime(2026, 1, 1, 0, 1, 0, tzinfo=UTC)
    summary = _loki_analysis(matrix_result, "count_by_labels", begin, finish, ["app"])
    assert summary["result_type"] == "matrix"
    assert summary["groups"] == [{"labels": {"app": "api"}, "value": 8.0}]
    sample = _loki_analysis(matrix_result, "sample", begin, finish, None)
    assert sample["data"][0]["avg"] == 4.0


@pytest.mark.asyncio
async def test_loki_query_uses_query_range_by_default_and_query_when_instant(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[tuple[str, dict[str, Any]]] = []

    class FakeClient:
        async def datasource(
            self, datasource_uid: str | None, datasource_name: str | None, expected: object
        ) -> dict[str, Any]:
            del datasource_uid, datasource_name, expected
            return {"uid": "loki", "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str,
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del uid, method, deadline
            seen.append((endpoint, params))
            return {"data": {"resultType": "streams", "result": []}}

    config = _metadata_config(tmp_path)
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    tool = create_server()._tool_manager.get_tool("grafana_query_loki")
    assert tool is not None

    range_res = await tool.fn(query='{app="api"}', datasource_uid="loki")
    instant_res = await tool.fn(
        query='count_over_time({app="api"}[5m])', datasource_uid="loki", instant=True
    )
    assert seen[0][0] == "/loki/api/v1/query_range"
    assert seen[1][0] == "/loki/api/v1/query"
    assert "hints" in range_res["meta"]
    assert instant_res["meta"]["query_type"] == "instant"


@pytest.mark.asyncio
async def test_loki_patterns_and_tempo_attributes_and_explore_panes_url(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[tuple[str, dict[str, Any]]] = []

    class FakeClient:
        async def datasource(
            self, datasource_uid: str | None, datasource_name: str | None, expected: object
        ) -> dict[str, Any]:
            del datasource_uid, datasource_name, expected
            return {"uid": "ds", "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str,
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del uid, method, deadline
            seen.append((endpoint, params))
            return {"data": [{"pattern": "<_> error", "samples": [[1, 5]]}]}

    config = _metadata_config(tmp_path)
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    server = create_server()

    loki_meta = server._tool_manager.get_tool("grafana_loki_metadata")
    assert loki_meta is not None
    pat_res = await loki_meta.fn(mode="patterns", query='{app="api"}', datasource_uid="loki")
    assert pat_res["items"] == [{"pattern": "<_> error", "samples": [[1, 5]]}]
    assert seen[-1][0] == "/loki/api/v1/patterns"

    tempo_tool = server._tool_manager.get_tool("grafana_query_tempo")
    assert tempo_tool is not None
    await tempo_tool.fn(
        mode="attribute_values",
        tag="service.name",
        datasource_uid="tempo",
        start="2026-01-01T00:00:00Z",
        end="2026-01-01T01:00:00Z",
    )
    assert seen[-1][0] == "/api/v2/search/tag/service.name/values"
    assert isinstance(seen[-1][1]["start"], int)
    assert isinstance(seen[-1][1]["end"], int)

    link_tool = server._tool_manager.get_tool("grafana_build_link")
    assert link_tool is not None
    link_res = await link_tool.fn(
        kind="explore",
        datasource_uid="prom",
        query="up",
        query_language="promql",
        variables={"env": ["prod", "staging"]},
    )
    assert "panes_url" in link_res
    panes_qs = parse_qs(urlsplit(link_res["panes_url"]).query)
    assert panes_qs["schemaVersion"] == ["1"]
    assert panes_qs["var-env"] == ["prod", "staging"]
