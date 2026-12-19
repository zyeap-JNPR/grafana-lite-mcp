from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from grafana_lite_mcp.auth import ROTATION_STALE_SECONDS, AuthManager
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.cookies import extract_cookies
from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.storage_state import read_state, state_lock


def config(path: Path) -> Config:
    return Config(
        "https://grafana.example.com/",
        path,
        None,
        "grafana_session",
        None,
        None,
        path.parent / "shots",
        7,
        10,
        "INFO",
    )


def test_cookie_scoping_rejects_identity_provider() -> None:
    cookies = extract_cookies(
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "x",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "expires": -1,
                },
                {
                    "name": "sso",
                    "value": "x",
                    "domain": "login.example.com",
                    "path": "/",
                    "expires": -1,
                },
            ]
        },
        "https://grafana.example.com/",
    )
    assert [item.name for item in cookies] == ["grafana_session"]


@pytest.mark.parametrize("content", [None, "{invalid"])
def test_missing_or_corrupt_state_is_lazy(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "state.json"
    if content:
        path.write_text(content)
        path.chmod(0o600)
    manager = AuthManager(config(path))
    started = time.monotonic()
    with pytest.raises(ToolError):
        manager.cookies()
    assert time.monotonic() - started < 1


def test_expired_cookie_fails_fast(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "x",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": 1,
                    }
                ]
            }
        )
    )
    path.chmod(0o600)
    started = time.monotonic()
    with pytest.raises(ToolError) as raised:
        AuthManager(config(path)).cookies()
    assert raised.value.error_code == "AUTH_EXPIRED"
    assert time.monotonic() - started < 1


def test_expired_cookie_is_scoped_for_expiry_detection() -> None:
    values = extract_cookies(
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "x",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "expires": 1,
                }
            ]
        },
        "https://grafana.example.com/",
    )
    assert len(values) == 1


def test_rejects_insecure_permissions(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("{}")
    path.chmod(0o644)
    with pytest.raises(ToolError) as raised:
        AuthManager(config(path)).cookies()
    assert raised.value.error_code == "AUTH_INSECURE_STATE"


def test_local_status_reports_sanitized_expiry_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_700_000_000.0
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "never-report-this",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": now + 600,
                    },
                    {
                        "name": "idp",
                        "value": "also-secret",
                        "domain": "login.example.com",
                        "path": "/",
                        "expires": now + 60,
                    },
                ]
            }
        )
    )
    path.chmod(0o600)
    monkeypatch.setattr("grafana_lite_mcp.auth.time.time", lambda: now)

    status = AuthManager(config(path)).local_status()

    assert status["authenticated"] is True
    assert status["cookie_expiry_only"] is True
    assert status["session_verified"] is False
    assert status["state_exists"] is True
    assert status["state_permissions"] == "0600"
    assert status["host"] == "grafana.example.com"
    assert status["applicable_cookie_count"] == 1
    assert status["earliest_expiry"] == now + 600
    assert status["remaining_lifetime_seconds"] == 600
    assert status["expires_soon"] is True
    assert isinstance(status["storage_state_mtime"], float)
    assert status["storage_state_age_seconds"] == 0
    assert status["rotation_stale"] is False
    assert "never-report-this" not in str(status)
    assert "also-secret" not in str(status)


def test_local_status_reports_missing_state_metadata(tmp_path: Path) -> None:
    status = AuthManager(config(tmp_path / "state.json")).local_status()

    assert status["authenticated"] is False
    assert status["cookie_expiry_only"] is True
    assert status["session_verified"] is False
    assert status["state_exists"] is False
    assert status["state_permissions"] is None
    assert status["storage_state_mtime"] is None
    assert status["storage_state_age_seconds"] is None
    assert status["error_code"] == "AUTH_EXPIRED"


def test_local_status_marks_unrotated_state_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_700_000_000.0
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "secret",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": now + 86400,
                    }
                ]
            }
        )
    )
    path.chmod(0o600)
    stale_at = now - ROTATION_STALE_SECONDS
    path.touch()
    os.utime(path, (stale_at, stale_at))
    monkeypatch.setattr("grafana_lite_mcp.auth.time.time", lambda: now)

    status = AuthManager(config(path)).local_status()

    assert status["rotation_stale"] is True
    assert status["storage_state_age_seconds"] == ROTATION_STALE_SECONDS


@pytest.mark.parametrize(
    "content",
    [
        "{broken",
        "[]",
        '{"cookies": null}',
        '{"cookies": [{"name": "x", "value": "secret", "expires": "bad"}]}',
        '{"cookies": [{"name": "x", "value": "secret", "expires": NaN}]}',
    ],
)
def test_invalid_state_is_not_reported_as_missing(tmp_path: Path, content: str) -> None:
    path = tmp_path / "state.json"
    path.write_text(content)
    path.chmod(0o600)
    with pytest.raises(ToolError) as raised:
        read_state(path)
    assert raised.value.error_code == "AUTH_INVALID_STATE"
    assert AuthManager(config(path)).local_status()["error_code"] == "AUTH_INVALID_STATE"


def test_login_lock_is_private_shared_and_released(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    with state_lock(path, "login"):
        with pytest.raises(ToolError) as raised:
            with state_lock(path, "login"):
                pytest.fail("Lock must not be reentrant")
        assert raised.value.error_code == "AUTH_BUSY"
        lock = path.with_name("state.json.login.lock")
        assert lock.stat().st_mode & 0o777 == 0o600
        assert lock.read_bytes() == b""
        # Cookie writes are independent of the five-minute sign-in lock.
        with state_lock(path, "write"):
            pass
    with state_lock(path, "login"):
        pass


def test_login_lock_releases_after_cancellation(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    with pytest.raises(KeyboardInterrupt):
        with state_lock(path, "login"):
            raise KeyboardInterrupt
    with state_lock(path, "login"):
        pass


def test_login_lock_rejects_symlink_and_unsafe_permissions(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    lock = path.with_name("state.json.login.lock")
    target = tmp_path / "target"
    target.write_text("do not touch")
    lock.symlink_to(target)
    with pytest.raises(OSError):
        with state_lock(path, "login"):
            pass
    assert target.read_text() == "do not touch"
    lock.unlink()
    lock.write_text("")
    lock.chmod(0o644)
    with pytest.raises(ToolError) as raised:
        with state_lock(path, "login"):
            pass
    assert raised.value.error_code == "AUTH_INSECURE_STATE"


def test_login_lock_excludes_other_processes(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from grafana_lite_mcp.storage_state import state_lock\n"
        "from grafana_lite_mcp.models import ToolError\n"
        "try:\n"
        "    with state_lock(Path(sys.argv[1]), 'login'):\n"
        "        sys.exit(0)\n"
        "except ToolError as error:\n"
        "    sys.exit(2 if error.error_code == 'AUTH_BUSY' else 3)\n"
    )
    with state_lock(path, "login"):
        result = subprocess.run(
            [sys.executable, "-c", script, str(path)],
            check=False,
            capture_output=True,
            timeout=10,
        )
    assert result.returncode == 2, result.stderr.decode()
    result = subprocess.run(
        [sys.executable, "-c", script, str(path)],
        check=False,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr.decode()


def test_dangling_state_symlink_is_not_missing_auth(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.symlink_to(tmp_path / "missing")
    manager = AuthManager(config(path))
    assert manager.local_status()["error_code"] == "AUTH_INSECURE_STATE"
    with pytest.raises(ToolError) as raised:
        manager.cookies()
    assert raised.value.error_code == "AUTH_INSECURE_STATE"


async def test_token_auth_status_and_bearer_header(tmp_path: Path, respx_mock: object) -> None:
    import httpx
    import respx

    from grafana_lite_mcp.client import GrafanaClient

    assert isinstance(respx_mock, respx.MockRouter)
    cfg = Config(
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
        token="glsa_secret_token",
    )
    status = AuthManager(cfg).local_status()
    assert status["authenticated"] is True
    assert status["auth_mode"] == "token"
    assert "glsa_secret_token" not in str(status)

    route = respx_mock.get("https://grafana.example.com/api/user").mock(
        return_value=httpx.Response(200, json={"id": 1, "login": "sa-reader"})
    )
    async with GrafanaClient(cfg) as client:
        user = await client.request("GET", "/api/user")
    assert user["login"] == "sa-reader"
    assert route.calls[0].request.headers["authorization"] == "Bearer glsa_secret_token"
    assert "cookie" not in route.calls[0].request.headers


async def test_discover_idp_hosts_and_init_wizard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, respx_mock: object
) -> None:
    import httpx
    import respx

    from grafana_lite_mcp.cli import _discover_idp_hosts, _run_init

    assert isinstance(respx_mock, respx.MockRouter)
    respx_mock.get("https://grafana.example.com/login").mock(
        return_value=httpx.Response(
            302, headers={"Location": "https://acme.okta.com/oauth2/v1/authorize"}
        )
    )
    for oauth_path in (
        "login/okta",
        "login/generic_oauth",
        "login/azuread",
        "login/saml",
        "login/google",
    ):
        respx_mock.get(f"https://grafana.example.com/{oauth_path}").mock(
            return_value=httpx.Response(404)
        )
    respx_mock.get("https://acme.okta.com/oauth2/v1/authorize").mock(
        return_value=httpx.Response(200, text="Sign in")
    )
    hosts = await _discover_idp_hosts("https://grafana.example.com/")
    assert "acme.okta.com" in hosts
    assert "oktacdn.com" in hosts
    assert "duosecurity.com" in hosts

    env_file = tmp_path / ".env"
    monkeypatch.setenv("GRAFANA_ENV_FILE", str(env_file))

    rc = await _run_init(
        url="https://grafana.example.com/",
        idp_hosts=[],
        persistent_profile=True,
        no_login=True,
    )
    assert rc == 0
    assert env_file.stat().st_mode & 0o777 == 0o600
    env_text = env_file.read_text()
    assert "GRAFANA_URL=https://grafana.example.com/" in env_text
    assert "acme.okta.com" in env_text
    assert "GRAFANA_BROWSER_PROFILE_DIR=" in env_text
    assert "GRAFANA_KEEPALIVE_INTERVAL_SECONDS=300" in env_text
    assert "GRAFANA_AUTO_REFRESH=1" in env_text


async def test_persistent_profile_login_and_auth_status_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, respx_mock: object
) -> None:
    from unittest.mock import AsyncMock, MagicMock

    import httpx
    import respx

    from grafana_lite_mcp.cli import _auth_login_locked
    from grafana_lite_mcp.server import create_server

    assert isinstance(respx_mock, respx.MockRouter)
    respx_mock.get("https://grafana.example.com/api/user").mock(
        return_value=httpx.Response(200, json={"id": 7, "login": "alice"})
    )

    state_path = tmp_path / "state.json"
    profile_dir = tmp_path / "browser-profile"
    cfg = Config(
        "https://grafana.example.com/",
        state_path,
        None,
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
        browser_profile_dir=profile_dir,
    )
    page = MagicMock()
    page.url = "https://grafana.example.com/"
    page.route = AsyncMock()
    page.goto = AsyncMock()
    page.wait_for_timeout = AsyncMock()

    user_resp = MagicMock()
    user_resp.status = 200
    user_resp.headers = {"content-type": "application/json"}
    user_resp.json = AsyncMock(return_value={"id": 7})

    context = MagicMock()
    context.pages = [page]
    context.new_page = AsyncMock(return_value=page)
    context.request.get = AsyncMock(return_value=user_resp)
    context.storage_state = AsyncMock(
        return_value={
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "fresh-cookie",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": time.time() + 3600,
                },
                {
                    "name": "idx",
                    "value": "okta-session",
                    "domain": "acme.okta.com",
                    "path": "/",
                    "secure": True,
                    "expires": time.time() + 86400,
                },
            ]
        }
    )
    context.close = AsyncMock()

    pw = MagicMock()
    pw.chromium.launch_persistent_context = AsyncMock(return_value=context)
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=pw)
    cm.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: cm)

    rc = await _auth_login_locked(cfg, refresh=False, allowed_idp_hosts={"acme.okta.com"})
    assert rc == 0
    assert profile_dir.stat().st_mode & 0o777 == 0o700
    saved = read_state(state_path)
    assert [c["name"] for c in saved["cookies"]] == ["grafana_session"]
    context.close.assert_awaited_once()

    # Verify grafana_auth_status(refresh_if_expired=True) triggers _auth_login when state is missing
    missing_state = tmp_path / "missing.json"
    monkeypatch.setenv("GRAFANA_URL", "https://grafana.example.com/")
    monkeypatch.setenv("GRAFANA_STORAGE_STATE_PATH", str(missing_state))

    async def fake_login(refresh: bool, idp_hosts: list[str], **_: object) -> int:
        missing_state.write_text(
            json.dumps(
                {
                    "cookies": [
                        {
                            "name": "grafana_session",
                            "value": "refreshed-cookie",
                            "domain": "grafana.example.com",
                            "path": "/",
                            "secure": True,
                            "expires": time.time() + 3600,
                        }
                    ]
                }
            )
        )
        missing_state.chmod(0o600)
        return 0

    monkeypatch.setattr("grafana_lite_mcp.cli._auth_login", fake_login)
    server = create_server()
    result = await server._tool_manager._tools["grafana_auth_status"].fn(
        verify=True, refresh_if_expired=True
    )
    assert result["authenticated"] is True
    assert result["refreshed"] is True
    assert result["session_verified"] is True


async def test_auth_refresh_auto_installs_missing_chromium_and_handles_locked_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, respx_mock: object
) -> None:
    from unittest.mock import AsyncMock, MagicMock

    import httpx
    import respx

    from grafana_lite_mcp.cli import _auth_login

    assert isinstance(respx_mock, respx.MockRouter)
    respx_mock.get("https://grafana.example.com/api/user").mock(
        return_value=httpx.Response(200, json={"id": 7, "login": "alice"})
    )

    state_dir = tmp_path / ".config/grafana-lite-mcp"
    state_dir.mkdir(parents=True)
    state_path = state_dir / "storage-state.json"
    state_path.write_text("{corrupt")
    state_path.chmod(0o600)
    profile_dir = state_dir / "browser-profile"
    profile_dir.mkdir(mode=0o700)
    (state_dir / ".env").write_text(
        "GRAFANA_URL=https://grafana.example.com/\nGRAFANA_IDP_HOSTS=acme.okta.com\n"
    )

    cfg = Config(
        "https://grafana.example.com/",
        state_path,
        None,
        "grafana_session",
        None,
        None,
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    monkeypatch.setattr("grafana_lite_mcp.cli.load_config", lambda: cfg)

    page = MagicMock()
    page.url = "https://grafana.example.com/"
    page.route = AsyncMock()
    page.goto = AsyncMock()
    page.wait_for_timeout = AsyncMock()

    user_resp = MagicMock()
    user_resp.status = 200
    user_resp.headers = {"content-type": "application/json"}
    user_resp.json = AsyncMock(return_value={"id": 7})

    context = MagicMock()
    context.pages = [page]
    context.new_page = AsyncMock(return_value=page)
    context.add_cookies = AsyncMock()
    context.request.get = AsyncMock(return_value=user_resp)
    context.storage_state = AsyncMock(
        return_value={
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "installed-and-refreshed",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": time.time() + 3600,
                }
            ]
        }
    )
    context.close = AsyncMock()

    browser = MagicMock()
    browser.new_context = AsyncMock(return_value=context)
    browser.close = AsyncMock()

    pw = MagicMock()
    pw.chromium.launch_persistent_context = AsyncMock(
        side_effect=[
            RuntimeError("BrowserType.launch_persistent_context: Executable doesn't exist at /x"),
            RuntimeError("Failed to create a ProcessSingleton for your profile directory"),
        ]
    )
    pw.chromium.launch = AsyncMock(return_value=browser)
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=pw)
    cm.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: cm)

    installed: list[bool] = []
    monkeypatch.setattr(
        "grafana_lite_mcp.browser.install_chromium",
        lambda: installed.append(True) or True,
    )

    rc = await _auth_login(refresh=True, idp_hosts=[])
    assert rc == 0
    assert installed == [True]
    assert pw.chromium.launch_persistent_context.await_count == 2
    pw.chromium.launch.assert_awaited_once_with(headless=False)
    browser.close.assert_awaited_once()
    assert read_state(state_path)["cookies"][0]["value"] == "installed-and-refreshed"


def test_find_fallback_chromium_executable_locates_cached_revision(tmp_path: Path) -> None:
    from grafana_lite_mcp.browser import find_fallback_chromium_executable

    cached_bin = (
        tmp_path
        / "ms-playwright"
        / "chromium-1243"
        / "chrome-mac-arm64"
        / "Google Chrome for Testing.app"
        / "Contents"
        / "MacOS"
        / "Google Chrome for Testing"
    )
    cached_bin.parent.mkdir(parents=True)
    cached_bin.write_text("binary")
    missing_bin = (
        tmp_path
        / "ms-playwright"
        / "chromium-1248"
        / "chrome-mac-arm64"
        / "Google Chrome for Testing.app"
        / "Contents"
        / "MacOS"
        / "Google Chrome for Testing"
    )
    err = RuntimeError(f"BrowserType.launch: Executable doesn't exist at {missing_bin}\nRun ...")
    assert find_fallback_chromium_executable(err) == str(cached_bin)


def test_auth_logout_works_without_grafana_url_and_purges_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from grafana_lite_mcp.cli import _auth_logout
    from grafana_lite_mcp.config import load_config

    load_config.cache_clear()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    monkeypatch.delenv("GRAFANA_ENV_FILE", raising=False)
    monkeypatch.chdir(tmp_path)
    state_path = tmp_path / "custom-state.json"
    state_path.write_text('{"cookies": []}')
    state_path.chmod(0o600)
    profile_dir = tmp_path / "custom-profile"
    profile_dir.mkdir(mode=0o700)
    (profile_dir / "Cookies").write_text("idp")
    monkeypatch.setenv("GRAFANA_STORAGE_STATE_PATH", str(state_path))
    monkeypatch.setenv("GRAFANA_BROWSER_PROFILE_DIR", str(profile_dir))

    assert _auth_logout(purge_all=False) == 0
    assert not state_path.exists()
    assert profile_dir.exists()

    state_path.write_text('{"cookies": []}')
    state_path.chmod(0o600)
    assert _auth_logout(purge_all=True) == 0
    assert not state_path.exists()
    assert not profile_dir.exists()


def test_init_custom_name_isolates_env_state_profile_and_mcp_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys
    from unittest.mock import AsyncMock

    from grafana_lite_mcp.cli import main

    for env_key in (
        "GRAFANA_ENV_FILE",
        "GRAFANA_URL",
        "GRAFANA_IDP_HOSTS",
        "GRAFANA_STORAGE_STATE_PATH",
        "GRAFANA_BROWSER_PROFILE_DIR",
        "GRAFANA_KEEPALIVE_INTERVAL_SECONDS",
    ):
        monkeypatch.setenv(env_key, "")
        monkeypatch.delenv(env_key)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(
        "grafana_lite_mcp.cli._discover_idp_hosts", AsyncMock(return_value={"sso.okta.com"})
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "grafana-lite-mcp",
            "init",
            "--name",
            "grafana-staging",
            "--url",
            "https://staging.grafana.example.com",
            "--no-login",
        ],
    )
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 0
    env_file = tmp_path / ".config/grafana-lite-mcp/grafana-staging.env"
    env_text = env_file.read_text()
    assert (
        "GRAFANA_STORAGE_STATE_PATH=~/.config/grafana-lite-mcp/grafana-staging-storage-state.json"
        in env_text
    )
    assert "GRAFANA_BROWSER_PROFILE_DIR=" in env_text
    assert "browser-profile-grafana-staging" in env_text


async def test_auth_status_refresh_if_expired_verifies_revoked_local_cookie(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, respx_mock: object
) -> None:
    import httpx
    import respx

    from grafana_lite_mcp.config import load_config
    from grafana_lite_mcp.server import create_server
    from grafana_lite_mcp.storage_state import write_state

    assert isinstance(respx_mock, respx.MockRouter)
    state_path = tmp_path / "revoked-state.json"
    write_state(
        state_path,
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "server-revoked",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": time.time() + 3600,
                }
            ]
        },
    )
    monkeypatch.setenv("GRAFANA_URL", "https://grafana.example.com/")
    monkeypatch.setenv("GRAFANA_STORAGE_STATE_PATH", str(state_path))
    monkeypatch.delenv("GRAFANA_TOKEN", raising=False)
    monkeypatch.delenv("GRAFANA_SESSION", raising=False)
    load_config.cache_clear()

    calls = 0

    def user_handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(401, json={"message": "Unauthorized"})
        return httpx.Response(200, json={"id": 1, "login": "alice"})

    respx_mock.get("https://grafana.example.com/api/user").mock(side_effect=user_handler)

    async def fake_login(refresh: bool, idp_hosts: list[str], **_: object) -> int:
        write_state(
            state_path,
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "fresh-after-401",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "secure": True,
                        "expires": time.time() + 3600,
                    }
                ]
            },
        )
        return 0

    monkeypatch.setattr("grafana_lite_mcp.cli._auth_login", fake_login)
    server = create_server()
    result = await server._tool_manager._tools["grafana_auth_status"].fn(
        verify=False, refresh_if_expired=True
    )
    assert calls == 2
    assert result["refreshed"] is True
    assert result["session_verified"] is True


def test_expired_error_hint_points_to_auth_status_refresh(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "old",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": 1,
                    }
                ]
            }
        )
    )
    path.chmod(0o600)
    status = AuthManager(config(path)).local_status()
    assert "grafana_auth_status(refresh_if_expired=True)" in str(status["action_required"])
    with pytest.raises(ToolError) as raised:
        AuthManager(config(path)).cookies()
    assert "grafana_auth_status(refresh_if_expired=True)" in raised.value.hint


@pytest.mark.parametrize("headless_succeeds", [True, False])
async def test_auth_login_headless_first_succeeds_or_falls_back_to_headed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, headless_succeeds: bool
) -> None:
    from grafana_lite_mcp.cli import _auth_login_locked

    cfg = config(tmp_path / "state.json")
    attempts: list[bool] = []

    async def fake_run(
        _cfg: Config,
        _initial: object,
        _idp: set[str],
        *,
        headless: bool,
        timeout_seconds: float,
    ) -> bool:
        attempts.append(headless)
        if headless:
            return headless_succeeds
        return True

    monkeypatch.setattr("grafana_lite_mcp.cli._run_browser_login", fake_run)
    rc = await _auth_login_locked(
        cfg, refresh=True, allowed_idp_hosts={"acme.okta.com"}, headless_first=True
    )
    assert rc == 0
    assert attempts == ([True] if headless_succeeds else [True, False])


def test_expired_auxiliary_cookie_does_not_fail_valid_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_700_000_000.0
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "valid-session",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": now + 600,
                    },
                    {
                        "name": "aux_pref",
                        "value": "expired-aux",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": now - 10,
                    },
                ]
            }
        )
    )
    path.chmod(0o600)
    monkeypatch.setattr("grafana_lite_mcp.auth.time.time", lambda: now)

    manager = AuthManager(config(path))
    cookies = manager.cookies()
    assert [item.name for item in cookies] == ["grafana_session"]

    status = manager.local_status()
    assert status["authenticated"] is True
    assert status["applicable_cookie_count"] == 1
    assert status["earliest_expiry"] == now + 600
    assert status["remaining_lifetime_seconds"] == 600
    assert status["expires_soon"] is True


def test_expired_session_cookie_fails_despite_valid_auxiliary_cookie(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_700_000_000.0
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "expired-session",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": now - 10,
                    },
                    {
                        "name": "aux_pref",
                        "value": "valid-aux",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "expires": now + 600,
                    },
                ]
            }
        )
    )
    path.chmod(0o600)
    monkeypatch.setattr("grafana_lite_mcp.auth.time.time", lambda: now)

    manager = AuthManager(config(path))
    with pytest.raises(ToolError) as raised:
        manager.cookies()
    assert raised.value.error_code == "AUTH_EXPIRED"

    status = manager.local_status()
    assert status["authenticated"] is False
    assert status["error_code"] == "AUTH_EXPIRED"


async def test_init_with_service_account_token_skips_idp_and_verifies_user(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    respx_mock: object,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import httpx
    import respx

    from grafana_lite_mcp.cli import _run_init

    assert isinstance(respx_mock, respx.MockRouter)
    for key in (
        "GRAFANA_URL",
        "GRAFANA_TOKEN",
        "GRAFANA_SERVICE_ACCOUNT_TOKEN",
        "GRAFANA_IDP_HOSTS",
        "GRAFANA_BROWSER_PROFILE_DIR",
    ):
        monkeypatch.delenv(key, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text("GRAFANA_TOKEN=glsa_test_token_123\n")
    env_file.chmod(0o600)
    monkeypatch.setenv("GRAFANA_ENV_FILE", str(env_file))

    async def fail_if_called(url: str) -> set[str]:
        raise AssertionError(f"IdP discovery should be skipped for token auth: {url}")

    monkeypatch.setattr("grafana_lite_mcp.cli._discover_idp_hosts", fail_if_called)
    user_route = respx_mock.get("https://grafana.example.com/api/user").mock(
        return_value=httpx.Response(200, json={"id": 7, "login": "sa-viewer"})
    )

    rc = await _run_init(url="https://grafana.example.com", idp_hosts=[], no_login=False)
    assert rc == 0
    assert user_route.called
    assert user_route.calls[0].request.headers["authorization"] == "Bearer glsa_test_token_123"
    env_text = env_file.read_text()
    assert "GRAFANA_URL=https://grafana.example.com/" in env_text
    assert "GRAFANA_TOKEN=glsa_test_token_123" in env_text
    assert "GRAFANA_BROWSER_PROFILE_DIR=" not in env_text
    err = capsys.readouterr().err
    assert "Verified Grafana Service Account token." in err
    assert '"mcpServers"' in err
    assert "--env-file" in err

    respx_mock.get("https://grafana.example.com/api/user").mock(return_value=httpx.Response(401))
    rc_bad = await _run_init(url="https://grafana.example.com", idp_hosts=[], no_login=False)
    assert rc_bad == 1


async def test_init_prints_mcp_snippet_default_and_named(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from unittest.mock import AsyncMock

    from grafana_lite_mcp.cli import _run_init

    for key in (
        "GRAFANA_ENV_FILE",
        "GRAFANA_URL",
        "GRAFANA_TOKEN",
        "GRAFANA_SERVICE_ACCOUNT_TOKEN",
        "GRAFANA_IDP_HOSTS",
        "GRAFANA_STORAGE_STATE_PATH",
        "GRAFANA_BROWSER_PROFILE_DIR",
        "GRAFANA_KEEPALIVE_INTERVAL_SECONDS",
        "GRAFANA_AUTO_REFRESH",
    ):
        monkeypatch.setenv(key, "")
        monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("grafana_lite_mcp.cli._discover_idp_hosts", AsyncMock(return_value=set()))

    assert await _run_init(url="https://grafana.example.com", idp_hosts=[], no_login=True) == 0
    default_err = capsys.readouterr().err
    assert '"grafana-lite"' in default_err
    assert '"--env-file"' not in default_err

    monkeypatch.delenv("GRAFANA_ENV_FILE", raising=False)
    assert (
        await _run_init(
            url="https://staging.grafana.example.com",
            idp_hosts=[],
            name="grafana-staging",
            no_login=True,
        )
        == 0
    )
    named_err = capsys.readouterr().err
    assert '"grafana-staging"' in named_err
    assert '"~/.config/grafana-lite-mcp/grafana-staging.env"' in named_err
