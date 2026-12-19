from datetime import UTC, datetime, timedelta
from math import floor
from pathlib import Path
from typing import Any

import pytest

import grafana_lite_mcp.server as server
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.server import _automatic_step, create_server
from grafana_lite_mcp.timeparse import parse_time, time_range


@pytest.mark.parametrize("span,budget", [(604800, 7), (61, 60), (60, 1), (0.5, 1)])
def test_point_budget_counts_inclusive_endpoints(span: float, budget: int) -> None:
    start = datetime(2026, 10, 1, tzinfo=UTC)
    end = start + timedelta(seconds=span)
    step = _automatic_step(start, end, budget)
    assert floor(span / step) + 1 <= budget


def test_relative_times_share_anchor_and_limit_errors_are_actionable() -> None:
    anchor = datetime(2026, 10, 6, tzinfo=UTC)
    assert parse_time("now", default=anchor) == anchor
    assert parse_time("now-7d", default=anchor) == anchor - timedelta(days=7)
    assert time_range("now-7d", "now", 7, anchor=anchor) == (anchor - timedelta(days=7), anchor)
    with pytest.raises(ToolError) as exc:
        time_range("now-14d", "now", 7, anchor=anchor)
    assert exc.value.details == {
        "requested_span_seconds": 14 * 86400,
        "max_span_seconds": 7 * 86400,
    }
    assert "compare" in exc.value.hint


@pytest.fixture
def fake_backend(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    class FakeClient:
        async def datasource(self, *args: Any) -> dict[str, Any]:
            return {"uid": "resolved", "jsonData": {}}

        async def datasource_request(
            self, uid: str, endpoint: str, params: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            calls.append({"uid": uid, "endpoint": endpoint, **params})
            if endpoint.endswith("/values"):
                return {"data": [str(n) for n in range(200)]}
            return {"data": {"resultType": "vector", "result": []}}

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
    monkeypatch.setattr(server, "GrafanaClient", lambda _: FakeClient())
    monkeypatch.setattr(server, "load_config", lambda: config)
    return calls


async def test_batch_anchor_and_replay_metadata(
    fake_backend: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    class Clock(datetime):
        ticks = 0

        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            cls.ticks += 1
            return datetime(2026, 10, 6, tzinfo=UTC) + timedelta(seconds=cls.ticks)

    monkeypatch.setattr(server, "datetime", Clock)
    tool = create_server()._tool_manager.get_tool("grafana_query_prometheus")
    assert tool is not None
    response = await tool.fn(
        query_specs=[
            {"id": "a", "query": "up", "time": "now"},
            {"id": "b", "query": "up", "time": "now", "result_mode": "compare"},
        ]
    )
    assert fake_backend[0]["time"] == fake_backend[1]["time"]
    assert fake_backend[2]["time"] == fake_backend[0]["time"] - 7 * 86400
    assert Clock.ticks == 1
    for item in response["results"]:
        assert item["execution"]["datasource_uid"] == "resolved"
        assert item["execution"]["time"] == "2026-10-06T00:00:01+00:00"
    assert response["results"][1]["execution"]["compare_offset"] == "7d"


async def test_explicit_step_rejects_extra_endpoint(fake_backend: list[dict[str, Any]]) -> None:
    tool = create_server()._tool_manager.get_tool("grafana_query_prometheus")
    assert tool is not None
    response = await tool.fn(
        query="up",
        start="2026-09-29T00:00:00Z",
        end="2026-10-06T00:00:00Z",
        step=86400,
        max_points=7,
    )
    assert response["error_code"] == "INVALID_INPUT"
    assert fake_backend == []


async def test_metric_names_filter_and_upstream_limit(fake_backend: list[dict[str, Any]]) -> None:
    tool = create_server()._tool_manager.get_tool("grafana_prometheus_metadata")
    assert tool is not None
    response = await tool.fn(mode="metric_names", matchers=['{job="webhooks"}'], limit=100, page=2)
    assert fake_backend[0]["match[]"] == ['{job="webhooks"}']
    assert fake_backend[0]["limit"] == 200
    assert len(response["items"]) == 100
    assert response["has_more"] is False
    assert response["meta"]["completeness"] == "unknown"
    assert response["meta"]["upstream_limit_reached"] is True


async def test_fixed_daily_range_replay(fake_backend: list[dict[str, Any]]) -> None:
    tool = create_server()._tool_manager.get_tool("grafana_query_prometheus")
    assert tool is not None
    response = await tool.fn(
        query="sum(increase(events_total[1d]))",
        start="2026-09-30T14:53:00Z",
        end="2026-10-06T14:53:00Z",
        step=86400,
        max_points=7,
        max_series=50,
        result_mode="compact",
    )
    execution = response["execution"]
    assert execution["datasource_uid"] == "resolved"
    assert execution["type"] == "range"
    assert execution["start"] == "2026-09-30T14:53:00+00:00"
    assert execution["end"] == "2026-10-06T14:53:00+00:00"
    assert execution["step"] == 86400
    assert execution["result_mode"] == "compact"
    assert execution["max_series"] == 50
    assert (fake_backend[0]["end"] - fake_backend[0]["start"]) / 86400 + 1 == 7
