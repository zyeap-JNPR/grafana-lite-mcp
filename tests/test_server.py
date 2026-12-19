from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from grafana_lite_mcp.cli import (
    _allowed_login_host,
    _auth_login,
    _configure_logging,
    _grafana_user_url,
    _idp_hosts,
    _keepalive,
    _login_idp_hosts,
)
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.server import create_server
from grafana_lite_mcp.storage_state import read_state, state_lock, write_state
from grafana_lite_mcp.timeparse import parse_duration


def test_server_registers_tool_budget_without_network_or_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*_: object, **__: object) -> None:
        pytest.fail("Startup must not use network or browser")

    monkeypatch.setattr("httpx.AsyncClient.send", forbidden)
    monkeypatch.setattr("playwright.async_api.async_playwright", forbidden)
    server = create_server()
    assert server is not None


@pytest.mark.asyncio
async def test_servers_keep_independent_clients() -> None:
    class FakeClient:
        def __init__(self, name: str) -> None:
            self.name = name

        async def request(self, method: str, path: str) -> dict[str, str]:
            assert (method, path) == ("GET", "/api/health")
            return {"client": self.name}

    first = create_server(client=FakeClient("first"))
    second = create_server(client=FakeClient("second"))
    first_health = first._tool_manager.get_tool("grafana_health")
    second_health = second._tool_manager.get_tool("grafana_health")
    assert first_health is not None and second_health is not None
    assert (await first_health.fn())["health"]["client"] == "first"
    assert (await second_health.fn())["health"]["client"] == "second"


def test_idp_host_accepts_hostname_and_origin() -> None:
    assert _idp_hosts(["https://company.okta.com/", "oktacdn.com"]) == {
        "company.okta.com",
        "oktacdn.com",
    }


def test_idp_host_rejects_paths() -> None:
    with pytest.raises(ToolError):
        _idp_hosts(["company.okta.com/app"])


@pytest.mark.parametrize(
    "value",
    [
        "http://company.okta.com",
        "https://company.okta.com:8443",
        "https://user:password@company.okta.com",
    ],
)
def test_idp_host_rejects_insecure_or_ambiguous_origins(value: str) -> None:
    with pytest.raises(ToolError):
        _idp_hosts([value])


def test_login_idp_hosts_merge_environment_and_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFANA_IDP_HOSTS", "company.okta.com, https://oktacdn.com/")
    assert _login_idp_hosts(["login.example.com"]) == {
        "company.okta.com",
        "oktacdn.com",
        "login.example.com",
    }


def test_login_host_allows_configured_origin_and_explicit_idp_subdomains() -> None:
    assert _allowed_login_host(
        "https://grafana.example.com/", "https://grafana.example.com/", set()
    )
    assert _allowed_login_host(
        "https://static.oktacdn.com/a", "https://grafana.example.com/", {"oktacdn.com"}
    )
    assert not _allowed_login_host(
        "https://child.grafana.example.com/",
        "https://grafana.example.com/",
        {"oktacdn.com"},
    )
    assert not _allowed_login_host(
        "https://grafana.example.com:8443/", "https://grafana.example.com/", set()
    )
    assert not _allowed_login_host(
        "http://static.oktacdn.com/", "https://grafana.example.com/", {"oktacdn.com"}
    )


def test_grafana_login_user_url_preserves_path_prefix(tmp_path: Path) -> None:
    config = Config(
        "https://grafana.example.com/observability/",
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

    assert _grafana_user_url(config) == "https://grafana.example.com/observability/api/user"


def test_auth_login_reports_missing_config_without_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    monkeypatch.delenv("GRAFANA_ENV_FILE", raising=False)

    def missing_config() -> Config:
        raise ToolError(
            "INVALID_INPUT", "GRAFANA_URL must be an absolute HTTP URL.", "Set GRAFANA_URL."
        )

    monkeypatch.setattr("grafana_lite_mcp.cli.load_config", missing_config)
    assert asyncio.run(_auth_login(True, [])) == 1
    output = capsys.readouterr().err
    assert "GRAFANA_URL must be an absolute HTTP URL" in output
    assert "Set GRAFANA_URL" in output
    assert "Traceback" not in output


def test_keepalive_issues_user_request_with_mocked_transport(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = Config(
        "https://grafana.example.com/",
        tmp_path / "state.json",
        "session-value",
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    paths: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, json={"id": 1})

    transport_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def http(_: object) -> httpx.AsyncClient:
        return transport_client

    monkeypatch.setattr("grafana_lite_mcp.client.GrafanaClient._http", http)
    asyncio.run(_keepalive(config))
    asyncio.run(transport_client.aclose())

    assert paths == ["/api/user"]


def test_configure_logging_uses_stderr_and_defaults_invalid_level(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    options: dict[str, object] = {}

    def basic_config(**kwargs: object) -> None:
        options.update(kwargs)

    monkeypatch.setattr("grafana_lite_mcp.cli.logging.basicConfig", basic_config)
    _configure_logging("not-a-level")

    assert options["level"] == logging.INFO
    assert options["stream"] is sys.stderr


def test_comparison_duration_is_bounded() -> None:
    assert parse_duration("7d").days == 7
    with pytest.raises(ToolError):
        parse_duration("0d")


def test_login_and_watcher_share_browser_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    monkeypatch.setattr("grafana_lite_mcp.cli.load_config", lambda: config)
    browser = MagicMock(side_effect=AssertionError("Must not start a second browser"))
    monkeypatch.setattr("playwright.async_api.async_playwright", browser)
    with state_lock(config.state_path, "login"):
        assert asyncio.run(_auth_login(refresh=True, idp_hosts=[])) == 1
    browser.assert_not_called()


@pytest.mark.parametrize("browser_closed", [False, True])
@pytest.mark.parametrize("cookie_expiry", [-1, 1])
def test_login_saves_only_grafana_cookies_and_verifies_closed_client(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    browser_closed: bool,
    cookie_expiry: int,
    capsys: pytest.CaptureFixture[str],
) -> None:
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
    cookies = [
        {
            "name": "grafana_session",
            "value": "old",
            "domain": ".example.com",
            "path": "/",
            "secure": True,
            "expires": -1,
        },
        {
            "name": "idp",
            "value": "do-not-persist",
            "domain": "login.example.com",
            "path": "/",
            "secure": True,
            "expires": -1,
        },
    ]
    write_state(config.state_path, {"cookies": cookies, "origins": [{"origin": "https://idp"}]})
    page = AsyncMock()
    response = MagicMock(status=200, headers={"content-type": "application/json"})
    response.json = AsyncMock(return_value={"id": 1})
    context = AsyncMock()
    context.new_page.return_value = page
    if browser_closed:
        page.goto.side_effect = RuntimeError("sensitive browser details")
    context.request.get.return_value = response
    context.storage_state.return_value = {
        "cookies": [{**cookies[0], "value": "new", "expires": cookie_expiry}, cookies[1]],
        "origins": [{"secret": "idp"}],
    }
    browser = AsyncMock()
    browser.new_context.return_value = context
    pw = MagicMock()
    pw.chromium.launch = AsyncMock(return_value=browser)
    playwright = MagicMock()
    playwright.__aenter__ = AsyncMock(return_value=pw)
    playwright.__aexit__ = AsyncMock(return_value=None)
    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: playwright)
    monkeypatch.setattr("grafana_lite_mcp.cli.load_config", lambda: config)
    seen: list[str] = []

    async def verify(_: object, method: str, path: str) -> dict[str, int]:
        assert (method, path) == ("GET", "/api/user")
        state = read_state(config.state_path)
        assert "origins" not in state
        seen.extend(item["value"] for item in state["cookies"])
        return {"id": 1}

    close = AsyncMock()
    monkeypatch.setattr("grafana_lite_mcp.client.GrafanaClient.request", verify)
    monkeypatch.setattr("grafana_lite_mcp.client.GrafanaClient.close", close)
    failed = browser_closed or cookie_expiry == 1
    assert asyncio.run(_auth_login(refresh=True, idp_hosts=[])) == (1 if failed else 0)
    initial = browser.new_context.call_args.kwargs["storage_state"]
    assert initial["origins"] == []
    assert [item["name"] for item in initial["cookies"]] == ["grafana_session"]
    assert initial["cookies"][0]["domain"] == config.host
    assert seen == ([] if failed else ["new"])
    assert config.state_path.stat().st_mode & 0o777 == 0o600
    if failed:
        close.assert_not_awaited()
        assert read_state(config.state_path)["cookies"][0]["value"] == "old"
    else:
        close.assert_awaited_once()
    browser.close.assert_awaited_once()
    with state_lock(config.state_path, "login"):
        pass
    assert "sensitive browser details" not in capsys.readouterr().err
