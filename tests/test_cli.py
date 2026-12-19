from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import httpx
import pytest
import respx

from grafana_lite_mcp import cli
from grafana_lite_mcp import client as client_mod
from grafana_lite_mcp import server as server_mod
from grafana_lite_mcp.config import Config


def _make_config(tmp_path: Path) -> Config:
    return Config(
        url="https://grafana.example.com/",
        state_path=tmp_path / "state.json",
        session=None,
        session_cookie_name="grafana_session",
        extra_cookies=None,
        org_id=None,
        screenshot_dir=tmp_path / "shots",
        max_lookback_days=7,
        timeout_seconds=10,
        log_level="INFO",
    )


def _run_main(monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["grafana-lite-mcp", *argv])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    return int(exc.value.code) if isinstance(exc.value.code, int) else 1


def _fake_client_cls(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeClient:
        def __init__(self, config: Config) -> None:
            self.config = config

        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

        async def request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
            return {"id": 1}

    monkeypatch.setattr(client_mod, "GrafanaClient", FakeClient)


def test_tools_lists_all_offline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GRAFANA_ENABLED_TOOLS", raising=False)
    monkeypatch.delenv("GRAFANA_DISABLED_TOOLS", raising=False)

    assert _run_main(monkeypatch, "tools") == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["count"] == 20
    assert len(payload["tools"]) == 20
    assert "parameters" not in payload["tools"][0]
    assert "\n" not in out.strip()


def test_tools_category_json_and_pretty(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GRAFANA_ENABLED_TOOLS", raising=False)
    monkeypatch.delenv("GRAFANA_DISABLED_TOOLS", raising=False)

    assert _run_main(monkeypatch, "tools", "--category", "prometheus", "--json", "--pretty") == 0
    out = capsys.readouterr().out
    assert "\n  " in out
    payload = json.loads(out)
    assert payload["count"] == len(server_mod.TOOL_CATEGORIES["prometheus"])
    assert payload["count"] > 0
    for entry in payload["tools"]:
        assert entry["category"] == "prometheus"
        assert "parameters" in entry
        assert isinstance(entry["parameters"], dict)


def test_tools_enabled_and_disabled_flags_and_env(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GRAFANA_ENABLED_TOOLS", "grafana_health,grafana_list_datasources")
    monkeypatch.setenv("GRAFANA_DISABLED_TOOLS", "grafana_health")
    assert _run_main(monkeypatch, "tools") == 0
    payload = json.loads(capsys.readouterr().out)
    assert [t["name"] for t in payload["tools"]] == ["grafana_list_datasources"]

    monkeypatch.delenv("GRAFANA_ENABLED_TOOLS", raising=False)
    monkeypatch.delenv("GRAFANA_DISABLED_TOOLS", raising=False)
    assert (
        _run_main(
            monkeypatch,
            "tools",
            "--enabled-tools",
            "grafana_health,grafana_list_datasources",
            "--disable-tools",
            "grafana_list_datasources",
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert [t["name"] for t in payload["tools"]] == ["grafana_health"]


def test_call_json_args_and_kv_coercion(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _make_config(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    _fake_client_cls(monkeypatch)

    captured: dict[str, dict[str, Any]] = {}
    orig_create_server = server_mod.create_server

    def wrapped_create_server(*args: Any, **kwargs: Any) -> Any:
        mcp = orig_create_server(*args, **kwargs)
        for name in ("grafana_query_loki", "grafana_run_panel_query"):
            tool = mcp._tool_manager.get_tool(name)

            async def _stub(_name: str = name, **params: Any) -> dict[str, Any]:
                captured[_name] = params
                return {"ok": True, "tool": _name}

            tool.fn = _stub
        return mcp

    monkeypatch.setattr(server_mod, "create_server", wrapped_create_server)

    rc = _run_main(
        monkeypatch,
        "call",
        "grafana_query_loki",
        "--args",
        '{"query":"{app=\\"api\\"}"}',
        "--arg",
        "limit=25",
        "--arg",
        "instant=true",
        "--arg",
        "group_by_labels=app,env",
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True, "tool": "grafana_query_loki"}
    loki_params = captured["grafana_query_loki"]
    assert loki_params["query"] == '{app="api"}'
    assert loki_params["limit"] == 25 and type(loki_params["limit"]) is int
    assert loki_params["instant"] is True
    assert loki_params["group_by_labels"] == ["app", "env"]

    rc = _run_main(
        monkeypatch,
        "call",
        "grafana_run_panel_query",
        "--arg",
        "dashboard_uid=1234",
        "--arg",
        "panel_ids=1,2",
    )
    assert rc == 0
    capsys.readouterr()
    panel_params = captured["grafana_run_panel_query"]
    assert panel_params["dashboard_uid"] == "1234"
    assert isinstance(panel_params["dashboard_uid"], str)
    assert panel_params["panel_ids"] == [1, 2]


def test_call_error_cases(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _make_config(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    _fake_client_cls(monkeypatch)

    assert _run_main(monkeypatch, "call", "nonexistent_tool") == 1
    assert "nonexistent_tool" in capsys.readouterr().err

    assert _run_main(monkeypatch, "call", "grafana_health", "--args", "{not-json") == 1
    assert "Invalid JSON" in capsys.readouterr().err

    orig_create_server = server_mod.create_server

    def err_create_server(*args: Any, **kwargs: Any) -> Any:
        mcp = orig_create_server(*args, **kwargs)
        tool = mcp._tool_manager.get_tool("grafana_health")

        async def _err() -> dict[str, Any]:
            return {"error_code": "UPSTREAM_ERROR", "message": "boom"}

        tool.fn = _err
        return mcp

    monkeypatch.setattr(server_mod, "create_server", err_create_server)
    assert _run_main(monkeypatch, "call", "grafana_health") == 1
    assert json.loads(capsys.readouterr().out)["error_code"] == "UPSTREAM_ERROR"


def test_query_subcommands_routing(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any] | None, bool]] = []

    async def fake_invoke(
        tool_name: str,
        *,
        raw_json_args: str | None = None,
        kv_args: list[str] | None = None,
        explicit_params: dict[str, Any] | None = None,
        pretty: bool = False,
    ) -> int:
        calls.append((tool_name, explicit_params, pretty))
        return 0

    monkeypatch.setattr(cli, "_invoke_tool_cli", fake_invoke)

    assert (
        _run_main(
            monkeypatch,
            "query",
            "prom",
            "up",
            "--uid",
            "prom-1",
            "--start",
            "now-1h",
            "--end",
            "now",
            "--mode",
            "topk_series",
            "--topk",
            "5",
        )
        == 0
    )
    name, params, _ = calls[-1]
    assert name == "grafana_query_prometheus"
    assert params is not None
    assert params["query"] == "up"
    assert params["datasource_uid"] == "prom-1"
    assert params["start"] == "now-1h"
    assert params["end"] == "now"
    assert params["result_mode"] == "topk_series"
    assert params["topk_limit"] == 5

    assert (
        _run_main(
            monkeypatch,
            "query",
            "loki",
            '{app="web"}',
            "--limit",
            "50",
            "--mode",
            "count",
            "--instant",
        )
        == 0
    )
    name, params, _ = calls[-1]
    assert name == "grafana_query_loki"
    assert params is not None
    assert params["query"] == '{app="web"}'
    assert params["limit"] == 50
    assert params["result_mode"] == "count"
    assert params["instant"] is True

    assert (
        _run_main(
            monkeypatch,
            "query",
            "tempo",
            "--mode",
            "diff",
            "--trace-id",
            "aaa111",
            "--compare-trace-id",
            "bbb222",
            "--format",
            "json",
        )
        == 0
    )
    name, params, _ = calls[-1]
    assert name == "grafana_query_tempo"
    assert params is not None
    assert params["mode"] == "diff"
    assert params["trace_id"] == "aaa111"
    assert params["compare_trace_id"] == "bbb222"
    assert params["format"] == "json"

    assert (
        _run_main(
            monkeypatch,
            "query",
            "panel",
            "dash1",
            "--panel-id",
            "3",
            "--var",
            "env=a",
            "--var",
            "env=b",
        )
        == 0
    )
    name, params, _ = calls[-1]
    assert name == "grafana_run_panel_query"
    assert params is not None
    assert params["dashboard_uid"] == "dash1"
    assert params["panel_id"] == 3
    assert params["panel_ids"] is None
    assert params["variables"] == {"env": ["a", "b"]}

    assert (
        _run_main(
            monkeypatch,
            "query",
            "panel",
            "dash1",
            "--panel-id",
            "3",
            "--panel-id",
            "7",
        )
        == 0
    )
    name, params, _ = calls[-1]
    assert name == "grafana_run_panel_query"
    assert params is not None
    assert params["panel_id"] is None
    assert params["panel_ids"] == [3, 7]

    assert _run_main(monkeypatch, "query", "ds", "sql-1", "--mode", "schema") == 0
    name, params, _ = calls[-1]
    assert name == "grafana_query_datasource"
    assert params is not None
    assert params["datasource_uid"] == "sql-1"
    assert params["mode"] == "schema"

    targets = [{"refId": "A", "rawSql": "SELECT 1"}]
    assert (
        _run_main(
            monkeypatch,
            "query",
            "ds",
            "sql-1",
            "--mode",
            "query",
            "--queries",
            json.dumps(targets),
        )
        == 0
    )
    name, params, _ = calls[-1]
    assert name == "grafana_query_datasource"
    assert params is not None
    assert params["mode"] == "query"
    assert params["queries"] == targets

    assert _run_main(monkeypatch, "query", "ds", "sql-1", "--queries", "{bad-json") == 1


def test_serve_flags_port_validation_and_warning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _make_config(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    monkeypatch.delenv("GRAFANA_ENABLED_TOOLS", raising=False)
    monkeypatch.delenv("GRAFANA_DISABLED_TOOLS", raising=False)

    captured: dict[str, Any] = {}

    class FakeServer:
        def run(self, *, transport: str) -> None:
            captured["transport"] = transport

    def fake_create_server(
        enable_tempo: bool = True,
        *,
        enabled_tools: list[str] | None = None,
        disabled_tools: list[str] | None = None,
        host: str = "127.0.0.1",
        port: int = 8000,
    ) -> FakeServer:
        captured["enable_tempo"] = enable_tempo
        captured["enabled_tools"] = enabled_tools
        captured["disabled_tools"] = disabled_tools
        captured["host"] = host
        captured["port"] = port
        return FakeServer()

    monkeypatch.setattr(server_mod, "create_server", fake_create_server)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "grafana-lite-mcp",
            "serve",
            "--transport",
            "streamable-http",
            "--host",
            "0.0.0.0",
            "--port",
            "9090",
            "--enabled-tools",
            "grafana_health,prometheus",
            "--disable-tools",
            "grafana_query_loki",
        ],
    )
    cli.main()
    assert captured == {
        "enable_tempo": True,
        "enabled_tools": ["grafana_health", "prometheus"],
        "disabled_tools": ["grafana_query_loki"],
        "host": "0.0.0.0",
        "port": 9090,
        "transport": "streamable-http",
    }
    assert "non-loopback" in capsys.readouterr().err

    assert _run_main(monkeypatch, "serve", "--port", "0") == 1
    assert "Port must be between 1 and 65535" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_discover_idp_hosts_parallel_and_union() -> None:
    base = "https://grafana.example.com"
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{base}/login").mock(side_effect=httpx.ConnectError("boom"))
        router.get(f"{base}/login/okta").mock(
            return_value=httpx.Response(
                302, headers={"location": "https://acme.okta.com/app/grafana/sso/saml"}
            )
        )
        router.get("https://acme.okta.com/app/grafana/sso/saml").mock(
            return_value=httpx.Response(200)
        )
        router.get(f"{base}/login/generic_oauth").mock(return_value=httpx.Response(404))
        router.get(f"{base}/login/azuread").mock(return_value=httpx.Response(404))
        router.get(f"{base}/login/saml").mock(return_value=httpx.Response(404))
        router.get(f"{base}/login/google").mock(
            return_value=httpx.Response(
                302, headers={"location": "https://accounts.google.com/o/oauth2/v2/auth"}
            )
        )
        router.get("https://accounts.google.com/o/oauth2/v2/auth").mock(
            return_value=httpx.Response(200)
        )

        found = await cli._discover_idp_hosts(base)

    assert {"acme.okta.com", "okta.com", "oktacdn.com", "duosecurity.com"}.issubset(found)
    assert {"accounts.google.com", "gstatic.com"}.issubset(found)


@pytest.mark.asyncio
async def test_run_browser_login_adaptive_polling_backoff(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _make_config(tmp_path)
    _fake_client_cls(monkeypatch)
    monkeypatch.setattr(cli, "write_state", lambda path, data: None)

    waits: list[float] = []
    poll_count = 0

    class FakeResponse:
        def __init__(self, status: int, body: dict[str, Any] | None = None) -> None:
            self.status = status
            self.headers = {"content-type": "application/json"}
            self._body = body or {}

        async def json(self) -> dict[str, Any]:
            return self._body

    class FakeRequest:
        async def get(self, url: str, **kwargs: Any) -> FakeResponse:
            nonlocal poll_count
            poll_count += 1
            if poll_count <= 5:
                return FakeResponse(401)
            return FakeResponse(200, {"id": 42})

    class FakePage:
        url = "https://grafana.example.com/login"

        async def route(self, pattern: str, handler: Any) -> None:
            return None

        async def goto(self, url: str) -> None:
            return None

        async def wait_for_timeout(self, ms: float) -> None:
            waits.append(ms)

    class FakeContext:
        pages = [FakePage()]
        request = FakeRequest()

        async def storage_state(self) -> dict[str, Any]:
            return {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "tok",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "secure": True,
                        "expires": time.time() + 3600,
                    }
                ]
            }

        async def close(self) -> None:
            return None

    class FakeBrowser:
        async def new_context(self, **kwargs: Any) -> FakeContext:
            return FakeContext()

        async def close(self) -> None:
            return None

    class FakeAsyncPW:
        async def __aenter__(self) -> object:
            return object()

        async def __aexit__(self, *args: object) -> None:
            return None

    async def fake_launch(pw: Any, *, headless: bool) -> FakeBrowser:
        return FakeBrowser()

    fake_pw_mod = ModuleType("playwright.async_api")
    fake_pw_mod.async_playwright = FakeAsyncPW  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace(async_api=fake_pw_mod))
    monkeypatch.setitem(sys.modules, "playwright.async_api", fake_pw_mod)
    monkeypatch.setattr(cli, "launch_chromium", fake_launch)

    completed = await cli._run_browser_login(
        cfg, None, {"okta.com"}, headless=False, timeout_seconds=30.0
    )
    assert completed is True
    assert waits == [250.0, 500.0, 1000.0, 2000.0, 2000.0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload,expected_rc",
    [
        (
            {
                "query": "bad{",
                "error": {"error_code": "UPSTREAM_ERROR", "message": "bad"},
            },
            1,
        ),
        (
            {
                "results": [
                    {"query": "a", "error": {"error_code": "UPSTREAM_ERROR", "message": "fail"}},
                    {"query": "b", "error_code": "TIMEOUT", "message": "timeout"},
                ]
            },
            1,
        ),
        (
            {
                "targets": [
                    {"refId": "A", "error": {"error_code": "INVALID_INPUT", "message": "bad"}},
                ]
            },
            1,
        ),
        (
            {
                "results": [
                    {"query": "a", "status": "ok"},
                    {"query": "b", "error": {"error_code": "UPSTREAM_ERROR", "message": "fail"}},
                ]
            },
            0,
        ),
    ],
)
async def test_invoke_tool_cli_exit_code_for_nested_and_batch_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    payload: dict[str, Any],
    expected_rc: int,
) -> None:
    cfg = _make_config(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    _fake_client_cls(monkeypatch)

    orig_create_server = server_mod.create_server

    def stub_create_server(*args: Any, **kwargs: Any) -> Any:
        mcp = orig_create_server(*args, **kwargs)
        tool = mcp._tool_manager.get_tool("grafana_health")

        async def _stub() -> dict[str, Any]:
            return payload

        tool.fn = _stub
        return mcp

    monkeypatch.setattr(server_mod, "create_server", stub_create_server)
    assert cli._is_error_result(payload) is (expected_rc == 1)
    rc = await cli._invoke_tool_cli("grafana_health")
    assert rc == expected_rc
    assert json.loads(capsys.readouterr().out) == payload


@pytest.mark.asyncio
async def test_invoke_tool_cli_invalid_arg_type_raises_tool_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from grafana_lite_mcp.models import ToolError

    cfg = _make_config(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    _fake_client_cls(monkeypatch)

    with pytest.raises(ToolError) as exc_info:
        await cli._invoke_tool_cli(
            "grafana_run_panel_query",
            kv_args=["dashboard_uid=d1", "variables=foo"],
        )
    assert exc_info.value.error_code == "INVALID_INPUT"
