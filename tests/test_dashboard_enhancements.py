from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from grafana_lite_mcp.browser import (
    _browser_storage_state,
    _same_origin_links,
    _same_origin_only,
    _screenshot_url,
    screenshot,
)
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.cookies import Cookie
from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.server import _dashboard_mode, _jsonpath_value


@pytest.fixture
def dashboard() -> dict[str, Any]:
    return {
        "dashboard": {
            "schemaVersion": 40,
            "templating": {"list": [{"name": "cluster"}, {"name": "instance"}]},
            "panels": [
                {
                    "id": 1,
                    "title": "Visible",
                    "type": "timeseries",
                    "description": "CPU",
                    "datasource": {"uid": "prom"},
                    "targets": [{"expr": 'up{cluster="$cluster"}'}],
                    "transformations": [{"id": "organize"}],
                    "fieldConfig": {"defaults": {"unit": "percent"}},
                },
                {
                    "id": 2,
                    "title": "Collapsed row",
                    "type": "row",
                    "collapsed": True,
                    "panels": [
                        {
                            "id": 3,
                            "title": "Nested",
                            "type": "stat",
                            "targets": [{"expr": "node_load1{instance=~[[instance]]}"}],
                        }
                    ],
                },
            ],
        }
    }


def test_panel_mode_discovers_collapsed_row_panels_and_metadata(
    dashboard: dict[str, Any],
) -> None:
    panels = _dashboard_mode(
        dashboard,
        "panels",
        None,
        False,
        include_field_config=True,
        include_transformations=True,
    )
    assert [panel["id"] for panel in panels] == [1, 2, 3]
    assert panels[0]["description"] == "CPU"
    assert panels[0]["transformations"] == [{"id": "organize"}]
    assert panels[0]["fieldConfig"] == {"defaults": {"unit": "percent"}}
    assert panels[0]["variables"] == ["cluster"]
    assert panels[2]["variables"] == ["instance"]


def test_panel_query_controls_filter_and_compact_output(dashboard: dict[str, Any]) -> None:
    dashboard["dashboard"]["templating"]["list"].append({"name": "min_interval"})
    dashboard["dashboard"]["panels"][0]["interval"] = "$min_interval"
    dashboard["dashboard"]["panels"][0]["targets"][0].update(
        {
            "editorMode": "code",
            "exemplar": False,
            "hide": False,
            "interval": "",
            "range": True,
            "datasource": {"uid": "prom"},
        }
    )
    panels = _dashboard_mode(dashboard, "panels", None, False, query_only=True)
    assert [p["id"] for p in panels] == [1, 3]
    assert panels[0] == {
        "id": 1,
        "title": "Visible",
        "type": "timeseries",
        "datasource": {"uid": "prom"},
        "interval": "$min_interval",
        "targets": [{"expr": 'up{cluster="$cluster"}'}],
        "variables": ["cluster", "min_interval"],
    }


def test_bounded_jsonpath_supports_indexes_wildcards_and_quoted_keys(
    dashboard: dict[str, Any],
) -> None:
    value = _jsonpath_value(dashboard["dashboard"], "$.panels[*].title")
    assert value == ["Visible", "Collapsed row"]
    assert _jsonpath_value(dashboard["dashboard"], "$.panels[0]['fieldConfig'].defaults.unit") == (
        "percent"
    )


@pytest.mark.parametrize("path", ["$", "$..panels", "$.panels[0:1]", "$.panels[?(@.id)]"])
def test_bounded_jsonpath_rejects_unbounded_features(path: str) -> None:
    with pytest.raises(ToolError):
        _jsonpath_value({"panels": []}, path)


def test_screenshot_url_includes_validated_dashboard_parameters(tmp_path: Path) -> None:
    config = Config(
        "https://grafana.example.com/",
        tmp_path / "state.json",
        None,
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    url = _screenshot_url(config, "dash", 7, "now-1h", "now", {"cluster": "prod/us"}, "dark")
    assert (
        url == "https://grafana.example.com/d/dash?viewPanel=7&from=now-1h&to=now"
        "&var-cluster=prod%2Fus&theme=dark"
    )


def test_same_origin_links_are_sanitized_deduplicated_and_bounded() -> None:
    links = _same_origin_links(
        [
            "../explore?api_token=private",
            "/d/one?token=secret",
            "https://outside.example.com/d/ignored",
            "https://grafana.example.com/d/one?token=other-secret",
            "https://grafana.example.com:8443/d/wrong-port",
            "http://grafana.example.com/d/wrong-scheme",
            "/d/two",
            "/d/three",
        ],
        "https://grafana.example.com/d/folder/current/",
        3,
    )

    assert links == [
        "https://grafana.example.com/d/folder/explore?api_token=%5BREDACTED%5D",
        "https://grafana.example.com/d/one?token=%5BREDACTED%5D",
        "https://grafana.example.com/d/two",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("url", "blocked"),
    [
        ("https://grafana.example.com/d/one", False),
        ("https://grafana.example.com:8443/d/one", True),
        ("http://grafana.example.com/d/one", True),
    ],
)
async def test_browser_route_allows_only_configured_origin(url: str, blocked: bool) -> None:
    route = SimpleNamespace(abort=AsyncMock(), continue_=AsyncMock())
    request = SimpleNamespace(url=url)

    await _same_origin_only(route, request, "https://grafana.example.com/")

    assert route.abort.await_count == int(blocked)
    assert route.continue_.await_count == int(not blocked)


def test_browser_storage_state_uses_environment_cookies_without_state_file(
    tmp_path: Path,
) -> None:
    config = Config(
        "https://grafana.example.com/",
        tmp_path / "missing-state.json",
        None,
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )

    assert _browser_storage_state(
        config, [Cookie("grafana_session", "session", "grafana.example.com", "/", True, -1)]
    ) == {
        "storage_state": {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "session",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                }
            ],
            "origins": [],
        }
    }


@pytest.mark.parametrize("panel_id,theme", [(0, None), (None, "system")])
def test_screenshot_url_rejects_invalid_parameters(panel_id: int | None, theme: str | None) -> None:
    config = Config(
        "https://grafana.example.com/",
        Path("state.json"),
        None,
        "grafana_session",
        None,
        None,
        Path("shots"),
        7,
        10,
        "INFO",
    )
    with pytest.raises(ToolError):
        _screenshot_url(config, "dash", panel_id, None, None, None, theme)


def test_v2_dashboard_elements_unwrap_and_summarize() -> None:
    v2_payload = {
        "metadata": {"name": "v2-uid", "generation": 4},
        "spec": {
            "title": "V2 Dashboard",
            "description": "Dynamic dashboard",
            "tags": ["v2"],
            "timeSettings": {"from": "now-6h", "to": "now"},
            "variables": [
                {
                    "name": "env",
                    "type": "custom",
                    "current": {"value": "prod"},
                }
            ],
            "elements": {
                "panel-1": {
                    "kind": "Panel",
                    "spec": {
                        "id": 1,
                        "title": "Requests",
                        "vizConfig": {"kind": "timeseries"},
                        "data": {
                            "spec": {
                                "queries": [
                                    {
                                        "spec": {
                                            "refId": "A",
                                            "query": {
                                                "spec": {"expr": 'rate(http_total{env="$env"}[5m])'}
                                            },
                                        }
                                    }
                                ]
                            }
                        },
                    },
                }
            },
        },
    }
    summary = _dashboard_mode(v2_payload, "summary", None, False)
    assert summary["isV2"] is True
    assert summary["panelCount"] == 1
    assert summary["panels"] == [
        {
            "id": 1,
            "title": "Requests",
            "type": "timeseries",
            "description": None,
            "queryCount": 1,
        }
    ]
    assert summary["variables"] == [
        {"name": "env", "type": "custom", "current": "prod", "label": None}
    ]


@pytest.mark.asyncio
async def test_run_panel_query_And_alerting_and_user_enhancements(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import grafana_lite_mcp.server as server_module
    from grafana_lite_mcp.server import create_server

    class FakeClient:
        async def request(self, method: str, path: str, query: dict[str, Any] | None = None) -> Any:
            del method
            if path == "/api/dashboards/uid/dash-1":
                return {
                    "dashboard": {
                        "uid": "dash-1",
                        "title": "Service",
                        "time": {"from": "now-1h", "to": "now"},
                        "templating": {
                            "list": [
                                {
                                    "name": "env",
                                    "type": "query",
                                    "current": {"value": ["prod", "stage"]},
                                }
                            ]
                        },
                        "panels": [
                            {
                                "id": 2,
                                "title": "Latency",
                                "type": "timeseries",
                                "datasource": {"uid": "prom-1", "type": "prometheus"},
                                "targets": [
                                    {
                                        "refId": "A",
                                        "expr": (
                                            'sum(rate(http_req{env=~"$env"}[$__rate_interval]))'
                                        ),
                                    }
                                ],
                            }
                        ],
                    },
                    "meta": {"version": 3},
                }
            if path == "/api/v1/provisioning/alert-rules":
                return [
                    {
                        "uid": "rule-1",
                        "title": "HighError",
                        "ruleGroup": "api",
                        "labels": {"team": "core"},
                    }
                ]
            if path == "/api/prometheus/grafana/api/v1/rules":
                return {
                    "data": {
                        "groups": [
                            {
                                "name": "api",
                                "rules": [
                                    {
                                        "uid": "rule-1",
                                        "state": "firing",
                                        "health": "ok",
                                        "alerts": [{"state": "Alerting"}],
                                    }
                                ],
                            }
                        ]
                    }
                }
            if path == "/api/annotations/tags":
                return {"result": {"tags": [{"tag": "deploy", "count": 5}]}}
            if path == "/api/user":
                return {
                    "id": 1,
                    "login": "alice",
                    "name": "Alice",
                    "email": "alice@example.com",
                    "orgId": 2,
                    "isGrafanaAdmin": False,
                }
            if path == "/api/user/orgs":
                return [{"orgId": 2, "name": "Main Org", "role": "Viewer"}]
            raise AssertionError(f"Unexpected path: {path} (query={query})")

        async def datasource(
            self, uid: str | None, name: str | None, expected: object = None
        ) -> dict[str, Any]:
            del uid, name, expected
            return {"uid": "prom-1", "name": "Prom", "type": "prometheus", "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str = "GET",
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del uid, endpoint, method, deadline
            return {
                "data": {
                    "resultType": "matrix",
                    "result": [
                        {
                            "metric": {"query": params["query"]},
                            "values": [[1700000000, "1.5"]],
                        }
                    ],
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
    mcp = create_server()

    run_panel = mcp._tool_manager.get_tool("grafana_run_panel_query")
    assert run_panel is not None
    panel_res = await run_panel.fn(dashboard_uid="dash-1", panel_id=2)
    assert panel_res["targets"][0]["expr"] == 'sum(rate(http_req{env=~"(prod|stage)"}[60s]))'

    alerting = mcp._tool_manager.get_tool("grafana_alerting")
    assert alerting is not None
    rules_res = await alerting.fn(mode="rules", state="firing", label_selectors=["team=core"])
    assert len(rules_res["items"]) == 1
    assert rules_res["items"][0]["state"] == "firing"
    assert rules_res["items"][0]["alerts"] == [{"state": "Alerting"}]

    annotations = mcp._tool_manager.get_tool("grafana_annotations")
    assert annotations is not None
    tags_res = await annotations.fn(mode="tags")
    assert tags_res["items"] == [{"tag": "deploy", "count": 5}]

    user_tool = mcp._tool_manager.get_tool("grafana_current_user")
    assert user_tool is not None
    user_res = await user_tool.fn(include_orgs=True)
    assert user_res["email"] == "alice@example.com"
    assert user_res["org_id"] == 2
    assert user_res["orgs"] == [{"orgId": 2, "name": "Main Org", "role": "Viewer"}]


@pytest.mark.asyncio
async def test_batch_panel_queries_dynamic_variables_and_post_datasource_metadata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import grafana_lite_mcp.server as server_module
    from grafana_lite_mcp.server import create_server

    recorded_ds_calls: list[tuple[str, str, dict[str, Any]]] = []

    class FakePostClient:
        async def request(self, method: str, path: str, query: dict[str, Any] | None = None) -> Any:
            del method, query
            if path == "/api/dashboards/uid/dash-post":
                return {
                    "dashboard": {
                        "uid": "dash-post",
                        "title": "Service",
                        "time": {"from": "now-1h", "to": "now"},
                        "templating": {
                            "list": [
                                {
                                    "name": "data_source",
                                    "type": "datasource",
                                    "current": {"value": "prom-post"},
                                },
                                {
                                    "name": "env",
                                    "type": "query",
                                    "current": {"value": ["production"]},
                                },
                                {
                                    "name": "topic",
                                    "type": "query",
                                    "allValue": ".*",
                                    "current": {"value": ["$__all"]},
                                },
                                {
                                    "name": "cluster",
                                    "type": "query",
                                    "datasource": {"uid": "$data_source"},
                                    "query": {
                                        "query": (
                                            'label_values(service_up{env=~"$env"},prometheus)'
                                        )
                                    },
                                    "current": {"value": "stale-cluster"},
                                },
                                {
                                    "name": "min_interval",
                                    "type": "custom",
                                    "current": {"value": "15m"},
                                },
                            ]
                        },
                        "panels": [
                            {
                                "id": 10,
                                "title": "Topic Rate",
                                "type": "timeseries",
                                "interval": "$min_interval",
                                "datasource": {"uid": "$data_source", "type": "prometheus"},
                                "targets": [
                                    {
                                        "refId": "A",
                                        "expr": (
                                            'sum(rate(msg_total{env=~"$env",topic=~"$topic"}'
                                            "[$__rate_interval]))"
                                        ),
                                    }
                                ],
                            },
                            {
                                "id": 20,
                                "title": "Cluster CPU",
                                "type": "timeseries",
                                "datasource": {"uid": "$data_source", "type": "prometheus"},
                                "targets": [
                                    {
                                        "refId": "A",
                                        "expr": ('sum(node_cpu{prometheus="$cluster"})'),
                                    }
                                ],
                            },
                        ],
                    },
                    "meta": {"version": 1},
                }
            raise AssertionError(f"Unexpected path: {path}")

        async def datasource(
            self, uid: str | None, name: str | None, expected: object = None
        ) -> dict[str, Any]:
            del name, expected
            return {
                "uid": uid or "prom-post",
                "name": "ThanosPost",
                "type": "prometheus",
                "jsonData": {"httpMethod": "POST"},
            }

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str = "GET",
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del uid, deadline
            recorded_ds_calls.append((method, endpoint, dict(params)))
            if endpoint == "/api/v1/label/prometheus/values":
                assert method == "GET"
                return {"status": "success", "data": ["monitoring/staging-cluster-1"]}
            if endpoint == "/api/v1/label/__name__/values":
                assert method == "GET"
                return {"status": "success", "data": ["msg_total", "node_cpu"]}
            if endpoint == "/api/v1/labels":
                assert method == "POST"
                return {"status": "success", "data": ["__name__", "env", "topic"]}
            if endpoint == "/api/v1/metadata":
                assert method == "GET"
                return {"status": "success", "data": {"msg_total": [{"type": "counter"}]}}
            return {
                "data": {
                    "resultType": "matrix",
                    "result": [
                        {
                            "metric": {"__name__": "test"},
                            "values": [[1700000000, "2.0"]],
                        }
                    ],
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
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakePostClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    mcp = create_server()

    prom_meta = mcp._tool_manager.get_tool("grafana_prometheus_metadata")
    assert prom_meta is not None
    metrics_res = await prom_meta.fn(mode="metrics", datasource_uid="prom-post")
    assert metrics_res["items"] == ["msg_total", "node_cpu"]
    labels_res = await prom_meta.fn(mode="labels", datasource_uid="prom-post")
    assert labels_res["items"] == ["__name__", "env", "topic"]
    meta_res = await prom_meta.fn(mode="metadata", datasource_uid="prom-post")
    assert meta_res["items"][0]["metric"] == "msg_total"

    run_panel = mcp._tool_manager.get_tool("grafana_run_panel_query")
    assert run_panel is not None
    batch_res = await run_panel.fn(
        dashboard_uid="dash-post",
        panel_ids=[10, 20],
        variables={"env": "staging"},
    )
    assert batch_res["resolved_variables"]["topic"] == ".*"
    assert batch_res["resolved_variables"]["cluster"] == "monitoring/staging-cluster-1"
    assert len(batch_res["panels"]) == 2
    assert batch_res["panels"][0]["step"] == 900
    assert (
        batch_res["panels"][0]["targets"][0]["expr"]
        == 'sum(rate(msg_total{env=~"staging",topic=~".*"}[915s]))'
    )
    assert (
        batch_res["panels"][1]["targets"][0]["expr"]
        == 'sum(node_cpu{prometheus="monitoring/staging-cluster-1"})'
    )


def test_timeparse_supports_compound_durations_and_date_rounding() -> None:
    from datetime import UTC, datetime

    from grafana_lite_mcp.timeparse import parse_duration, parse_time

    assert parse_duration("1h30m").total_seconds() == 5400
    assert parse_duration("500ms").total_seconds() == 0.5
    anchor = datetime(2026, 4, 19, 14, 35, 20, tzinfo=UTC)
    assert parse_time("now/d", default=anchor) == datetime(2026, 4, 19, 0, 0, 0, tzinfo=UTC)
    assert parse_time("now-1d/d", default=anchor) == datetime(2026, 4, 18, 0, 0, 0, tzinfo=UTC)
    assert parse_time("now-1h30m", default=anchor) == datetime(2026, 4, 19, 13, 5, 20, tzinfo=UTC)


@pytest.mark.asyncio
async def test_screenshot_validates_viewport_before_loading_auth_state(tmp_path: Path) -> None:
    config = Config(
        "https://grafana.example.com/",
        tmp_path / "missing-state.json",
        None,
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    with pytest.raises(ToolError, match="Invalid screenshot width"):
        await screenshot(config, "dash", None, None, None, None, 100, 900, None, None)


def test_tool_schemas_expose_inline_enums() -> None:
    from grafana_lite_mcp.server import create_server

    mcp = create_server()
    tools = mcp._tool_manager._tools
    assert len(tools) == 20
    for tool_name, prop_name, expected in [
        ("grafana_get_dashboard", "mode", "summary"),
        ("grafana_query_tempo", "mode", "services"),
        ("grafana_loki_metadata", "mode", "labels"),
        ("grafana_alerting", "mode", "rules"),
        ("grafana_build_link", "kind", "explore"),
    ]:
        schema = tools[tool_name].parameters
        assert "$defs" not in schema
        assert expected in schema["properties"][prop_name]["enum"]


@pytest.mark.asyncio
async def test_tempo_discovery_loki_aliases_and_pagination_has_more(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import grafana_lite_mcp.server as server_module
    from grafana_lite_mcp.server import create_server

    seen_ds_calls: list[tuple[str, dict[str, Any]]] = []
    seen_api_calls: list[tuple[str, dict[str, Any] | None]] = []

    class FakeDiscoveryClient:
        async def request(self, method: str, path: str, query: dict[str, Any] | None = None) -> Any:
            del method
            seen_api_calls.append((path, query))
            if path == "/api/dashboards/uid/dash-v/versions":
                return [{"id": 2, "version": 2}, {"id": 1, "version": 1}]
            if path == "/api/annotations":
                return [{"id": 1}, {"id": 2}, {"id": 3}, {"id": 4}, {"id": 5}]
            raise AssertionError(f"Unexpected path: {path}")

        async def datasource(
            self, uid: str | None, name: str | None, expected: object = None
        ) -> dict[str, Any]:
            del uid, name
            ds_type = expected if isinstance(expected, str) else "tempo"
            return {"uid": f"{ds_type}-1", "name": ds_type, "type": ds_type, "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str = "GET",
            headers: dict[str, str] | None = None,
            deadline: float | None = None,
        ) -> Any:
            del uid, method, headers, deadline
            seen_ds_calls.append((endpoint, dict(params)))
            if endpoint in {
                "/api/search/tag/service.name/values",
                "/api/v2/search/tag/service.name/values",
            }:
                return {"tagValues": ["checkout", "payments"]}
            if endpoint == "/api/v2/search/tags":
                return {"scopes": [{"name": "span", "tags": ["http.status_code", "service.name"]}]}
            if endpoint == "/api/v2/search/tag/http.status_code/values":
                return {"tagValues": [{"value": "200"}, {"value": "500"}]}
            if endpoint == "/api/search":
                return {"traces": [{"traceID": "abc123"}]}
            if endpoint == "/loki/api/v1/labels":
                return {"data": ["app", "env", "namespace"]}
            if endpoint == "/loki/api/v1/series":
                return {"data": [{"app": "api", "env": "prod"}]}
            raise AssertionError(f"Unexpected endpoint: {endpoint}")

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
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeDiscoveryClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    mcp = create_server()

    tempo = mcp._tool_manager._tools["grafana_query_tempo"].fn
    assert (await tempo(mode="services"))["data"] == {"tagValues": ["checkout", "payments"]}
    assert (await tempo(mode="tag_names"))["data"] == {
        "scopes": [{"name": "span", "tags": ["http.status_code", "service.name"]}]
    }
    assert (await tempo(mode="tag_values", tag="http.status_code"))["data"] == {
        "tagValues": [{"value": "200"}, {"value": "500"}]
    }
    search_res = await tempo(mode="search")
    assert search_res["data"] == {"traces": [{"traceID": "abc123"}]}
    assert any(ep == "/api/search" and "q" not in p for ep, p in seen_ds_calls)

    loki_meta = mcp._tool_manager._tools["grafana_loki_metadata"].fn
    labels_res = await loki_meta(mode="labels", limit=2, page=1)
    assert labels_res["items"] == ["app", "env"]
    assert labels_res["has_more"] is True

    series_res = await loki_meta(mode="series", matchers=['{app="api"}'])
    assert series_res["items"] == [{"app": "api", "env": "prod"}]
    series_params = next(p for ep, p in seen_ds_calls if ep == "/loki/api/v1/series")
    assert series_params["match[]"] == ['{app="api"}']
    assert "query" not in series_params

    get_dash = mcp._tool_manager._tools["grafana_get_dashboard"].fn
    versions_res = await get_dash(dashboard_uid="dash-v", mode="versions", limit=1, page=1)
    assert versions_res["has_more"] is True

    annotations = mcp._tool_manager._tools["grafana_annotations"].fn
    ann_page2 = await annotations(mode="list", limit=2, page=2)
    assert [item["id"] for item in ann_page2["items"]] == [3, 4]
    assert ann_page2["has_more"] is True


@pytest.mark.asyncio
async def test_run_panel_query_executes_expr_targets_and_isolates_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import grafana_lite_mcp.server as server_module
    from grafana_lite_mcp.server import create_server

    class FakeExprClient:
        async def request(self, method: str, path: str, query: dict[str, Any] | None = None) -> Any:
            del method, query
            assert path == "/api/dashboards/uid/dash-expr"
            return {
                "dashboard": {
                    "uid": "dash-expr",
                    "title": "Expr Dashboard",
                    "time": {"from": "now-1h", "to": "now"},
                    "templating": {
                        "list": [
                            {
                                "name": "env",
                                "type": "custom",
                                "current": {"value": ["dev", "test"]},
                            }
                        ]
                    },
                    "panels": [
                        {
                            "id": 1,
                            "title": "Ratio",
                            "type": "timeseries",
                            "datasource": {"uid": "prom-1", "type": "prometheus"},
                            "targets": [
                                {
                                    "refId": "A",
                                    "expr": 'sum(req_total{env!~"$env",cluster="${env:glob}"})',
                                },
                                {
                                    "refId": "B",
                                    "datasource": {"uid": "__expr__", "type": "__expr__"},
                                    "type": "math",
                                    "expression": "$A * 100",
                                },
                                {
                                    "refId": "C",
                                    "datasource": {"uid": "missing-ds", "type": "prometheus"},
                                    "expr": "up",
                                },
                            ],
                        }
                    ],
                },
                "meta": {"version": 1},
            }

        async def datasource(
            self, uid: str | None, name: str | None, expected: object = None
        ) -> dict[str, Any]:
            del name, expected
            if uid == "missing-ds":
                raise ToolError("DATASOURCE_NOT_FOUND", "Datasource missing.", "Check UID.")
            return {"uid": uid or "prom-1", "name": "Prom", "type": "prometheus", "jsonData": {}}

        async def datasource_request(
            self,
            uid: str,
            endpoint: str,
            params: dict[str, Any],
            *,
            method: str = "GET",
            deadline: float | None = None,
        ) -> dict[str, Any]:
            del uid, endpoint, method, deadline
            if "broken_query" in params.get("query", ""):
                raise ToolError("UPSTREAM_ERROR", "PromQL parse error.", "Fix syntax.")
            return {
                "data": {
                    "resultType": "matrix",
                    "result": [{"metric": {}, "values": [[1700000000, "2.5"]]}],
                }
            }

        async def query_ds(
            self, queries: list[dict[str, Any]], from_ms: int, to_ms: int
        ) -> dict[str, Any]:
            assert len(queries) == 2
            assert {q["refId"] for q in queries} == {"A", "B"}
            assert from_ms < to_ms
            return {
                "results": {
                    "B": {
                        "frames": [
                            {
                                "schema": {"fields": [{"name": "Time"}, {"name": "B"}]},
                                "data": {"values": [[1700000000000], [250.0]]},
                            }
                        ]
                    }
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
    monkeypatch.setattr(server_module, "GrafanaClient", lambda _: FakeExprClient())
    monkeypatch.setattr(server_module, "load_config", lambda: config)
    mcp = create_server()

    res = await mcp._tool_manager._tools["grafana_run_panel_query"].fn(
        dashboard_uid="dash-expr", panel_id=1
    )
    by_ref = {t["refId"]: t for t in res["targets"]}
    assert by_ref["A"]["expr"] == 'sum(req_total{env!~"(dev|test)",cluster="{dev,test}"})'
    assert by_ref["B"]["expression"] == "$A * 100"
    assert by_ref["B"]["result"]["data"]["frames"][0]["data"]["values"] == [
        [1700000000000],
        [250.0],
    ]
    assert by_ref["C"]["error"]["error_code"] == "DATASOURCE_NOT_FOUND"


@pytest.mark.asyncio
async def test_browser_page_info_supports_service_account_token_without_cookie_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from unittest.mock import AsyncMock, MagicMock

    from grafana_lite_mcp.browser import page_info

    config = Config(
        "https://grafana.example.com/",
        tmp_path / "nonexistent-state.json",
        None,
        "grafana_session",
        None,
        "2",
        tmp_path / "shots",
        7,
        10,
        "INFO",
        token="glsa_secret_token",
    )

    captured_routes: list[Any] = []
    page = MagicMock()
    page.url = "https://grafana.example.com/d/dash-1/overview"
    page.title = AsyncMock(return_value="Overview")
    page.locator.return_value.evaluate_all = AsyncMock(return_value=[])
    page.locator.return_value.inner_text = AsyncMock(return_value="Healthy")
    page.goto = AsyncMock()
    page.wait_for_timeout = AsyncMock()

    async def capture_route(_pattern: str, handler: Any) -> None:
        captured_routes.append(handler)

    page.route = capture_route
    user_resp = MagicMock(status=200, headers={"content-type": "application/json"})
    user_resp.json = AsyncMock(return_value={"id": 1})
    context = MagicMock()
    context.request.get = AsyncMock(return_value=user_resp)
    context.new_page = AsyncMock(return_value=page)
    context.close = AsyncMock()
    browser = MagicMock()
    browser.new_context = AsyncMock(return_value=context)
    browser.close = AsyncMock()

    pw = MagicMock()
    pw.chromium.launch = AsyncMock(return_value=browser)
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=pw)
    cm.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: cm)

    res = await page_info(config, "/d/dash-1/overview", include_text=True, max_links=5)
    assert res["title"] == "Overview"
    browser.new_context.assert_awaited_once_with(storage_state={"cookies": [], "origins": []})

    same_origin_route = MagicMock()
    same_origin_route.request.url = "https://grafana.example.com/api/dashboards/uid/dash-1"
    same_origin_route.request.headers = {"accept": "application/json"}
    same_origin_route.continue_ = AsyncMock()
    await captured_routes[0](same_origin_route, same_origin_route.request)
    forwarded_headers = {
        k.lower(): v for k, v in same_origin_route.continue_.call_args.kwargs["headers"].items()
    }
    assert forwarded_headers["authorization"] == "Bearer glsa_secret_token"
    assert forwarded_headers["x-grafana-org-id"] == "2"

    cross_origin_route = MagicMock()
    cross_origin_route.request.url = "https://evil.example.test/collect"
    cross_origin_route.abort = AsyncMock()
    await captured_routes[0](cross_origin_route, cross_origin_route.request)
    cross_origin_route.abort.assert_awaited_once()
