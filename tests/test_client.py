from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path

import httpx
import pytest
import respx

from grafana_lite_mcp.client import MAX_BYTES, GrafanaClient
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.storage_state import write_state


def make_client(tmp_path: Path, timeout: float = 10) -> GrafanaClient:
    return GrafanaClient(
        Config(
            "https://grafana.example.com/",
            tmp_path / "state.json",
            "session-value",
            "grafana_session",
            None,
            None,
            tmp_path / "shots",
            7,
            timeout,
            "INFO",
        )
    )


def test_url_encodes_list_parameters_as_repeated_values(tmp_path: Path) -> None:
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
    url = GrafanaClient(config)._url("/api/search", {"tag": ["one", "two"], "empty": []})
    assert "tag=one&tag=two" in url
    assert "empty" not in url


def test_short_lived_query_cache_is_empty_on_client_creation(tmp_path: Path) -> None:
    client = GrafanaClient(
        Config(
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
    )
    assert client._query_cache == {}


@pytest.mark.asyncio
async def test_cache_clear_preserves_unrelated_inflight_tasks(tmp_path: Path) -> None:
    client = GrafanaClient(
        Config(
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
    )
    task = asyncio.create_task(asyncio.sleep(1))
    client._inflight["unrelated"] = task
    client._clear_cached_state()
    assert not task.cancelled()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_auth_cache_clear_cancels_unrelated_inflight_tasks(tmp_path: Path) -> None:
    client = GrafanaClient(
        Config(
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
    )
    task = asyncio.create_task(asyncio.sleep(1))
    client._inflight["unrelated"] = task
    client._clear_cached_state(cancel_inflight=True)
    await asyncio.sleep(0)
    assert task.cancelled()


@pytest.mark.asyncio
async def test_datasource_request_falls_back_only_for_missing_primary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("INFO")
    client = GrafanaClient(
        Config(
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
    )
    calls: list[str] = []

    async def request(method: str, path: str, **_: object) -> object:
        calls.append(path)
        if len(calls) == 1:
            raise ToolError("NOT_FOUND", "missing", "retry")
        return {"data": "fallback"}

    monkeypatch.setattr(client, "request", request)
    assert await client.datasource_request("prom", "/api/v1/query", {}) == {"data": "fallback"}
    assert calls == [
        "/api/datasources/uid/prom/resources/api/v1/query",
        "/api/datasources/proxy/uid/prom/api/v1/query",
    ]
    assert "Datasource route fallback datasource_uid=prom from=resources to=proxy" in caplog.text


@pytest.mark.asyncio
async def test_datasource_request_does_not_retry_auth(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = GrafanaClient(
        Config(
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
    )

    async def request(*_: object, **__: object) -> object:
        raise ToolError("AUTH_EXPIRED", "expired", "login")

    monkeypatch.setattr(client, "request", request)
    with pytest.raises(ToolError, match="expired"):
        await client.datasource_request("prom", "/api/v1/query", {})


@pytest.mark.asyncio
async def test_auth_failure_reloads_changed_cookies_and_retries_once(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    write_state(
        client.config.state_path,
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "old",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                }
            ]
        },
    )
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            assert request.headers["cookie"] == "grafana_session=old"
            write_state(
                client.config.state_path,
                {
                    "cookies": [
                        {
                            "name": "grafana_session",
                            "value": "new",
                            "domain": "grafana.example.com",
                            "path": "/",
                            "secure": True,
                            "expires": -1,
                        }
                    ]
                },
            )
            return httpx.Response(401)
        assert request.headers["cookie"] == "grafana_session=new"
        return httpx.Response(200, json={"ok": True})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    assert await client.request("GET", "/api/user") == {"ok": True}
    assert calls == 2
    await client.close()


@pytest.mark.asyncio
async def test_auth_failure_with_unchanged_cookies_does_not_retry(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401)

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError, match="session expired") as raised:
        await client.request("GET", "/api/user")
    assert raised.value.error_code == "AUTH_EXPIRED"
    assert calls == 1
    await client.close()


@pytest.mark.asyncio
async def test_auth_failure_after_reload_retry_raises_once(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    write_state(
        client.config.state_path,
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "old",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                }
            ]
        },
    )
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            write_state(
                client.config.state_path,
                {
                    "cookies": [
                        {
                            "name": "grafana_session",
                            "value": "new",
                            "domain": "grafana.example.com",
                            "path": "/",
                            "secure": True,
                            "expires": -1,
                        }
                    ]
                },
            )
        return httpx.Response(401)

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError, match="session expired"):
        await client.request("GET", "/api/user")
    assert calls == 2
    await client.close()


@pytest.mark.asyncio
async def test_auth_reload_does_not_retry_after_deadline_expires(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = make_client(tmp_path)
    write_state(
        client.config.state_path,
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "old",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                }
            ]
        },
    )
    calls = 0

    def remaining_timeout(_: float | None) -> float:
        if calls:
            raise ToolError("TIMEOUT", "Grafana request timed out.", "Try again.")
        return 1

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        write_state(
            client.config.state_path,
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "new",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "secure": True,
                        "expires": -1,
                    }
                ]
            },
        )
        return httpx.Response(401)

    monkeypatch.setattr(client, "_remaining_timeout", remaining_timeout)
    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError) as raised:
        await client.request("GET", "/api/user")
    assert raised.value.error_code == "AUTH_EXPIRED"
    assert calls == 1
    await client.close()


@pytest.mark.asyncio
async def test_datasource_post_sends_form_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = GrafanaClient(
        Config(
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
    )
    received: dict[str, object] = {}

    async def request(method: str, path: str, **kwargs: object) -> object:
        received.update({"method": method, "path": path, **kwargs})
        return {"data": "ok"}

    monkeypatch.setattr(client, "request", request)
    await client.datasource_request("prom", "/api/v1/query", {"query": "up"}, method="POST")
    assert received["method"] == "POST"
    assert received["body"] == {"query": "up"}
    assert received["form_body"] is True


@pytest.mark.asyncio
async def test_http_client_is_lazy_reusable_and_closed(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    assert client._http_client is None

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    first = await client.request("GET", "/api/health")
    second = await client.request("GET", "/api/health")
    assert first == second == {"ok": True}
    assert client._http_client.headers.get("cookie") is None
    await client.close()
    assert client._http_client is None


@pytest.mark.asyncio
async def test_get_requests_coalesce_and_cached_values_are_isolated(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.headers["cookie"] == "grafana_session=session-value"
        await asyncio.sleep(0.01)
        return httpx.Response(200, json={"items": [{"value": 1}]})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    first, second = await asyncio.gather(
        client.request("GET", "/api/search"), client.request("GET", "/api/search")
    )
    first["items"][0]["value"] = 99
    later = await client.request("GET", "/api/search")
    assert calls == 1
    assert second == {"items": [{"value": 1}]}
    assert later == {"items": [{"value": 1}]}
    assert client._inflight == {}
    await client.close()


@pytest.mark.asyncio
async def test_streaming_response_stops_at_size_cap(tmp_path: Path) -> None:
    client = make_client(tmp_path)

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (MAX_BYTES + 1))

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError, match="size cap"):
        await client.request("GET", "/api/search")
    await client.close()


@pytest.mark.asyncio
async def test_bad_query_returns_actionable_sanitized_details(tmp_path: Path) -> None:
    client = make_client(tmp_path)

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={
                "status": "error",
                "errorType": "bad_data",
                "error": 'invalid parameter "query": parse error',
            },
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError) as raised:
        await client.request("GET", "/api/query")
    assert raised.value.error_code == "INVALID_INPUT"
    assert raised.value.details == {
        "upstream_status": 400,
        "upstream_error_type": "bad_data",
    }
    assert "parse error" not in str(raised.value.response())
    await client.close()


@pytest.mark.asyncio
async def test_datasource_fallback_uses_single_absolute_deadline(tmp_path: Path) -> None:
    client = make_client(tmp_path, timeout=0.05)

    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.035)
        if "/resources/" in request.url.path:
            return httpx.Response(404)
        return httpx.Response(200, json={"fallback": True})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError, match="timed out"):
        await client.datasource_request("prom", "/api/v1/query", {})
    await client.close()


def test_lru_cache_evicts_oldest_entry_at_entry_limit(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    for number in range(65):
        client._cache(f"GET:{number}", "/api/search", {"number": number})
    assert len(client._query_cache) == 64
    assert "GET:0" not in client._query_cache
    assert "GET:64" in client._query_cache


@pytest.mark.asyncio
async def test_auth_state_change_and_permission_failure_clear_cached_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = make_client(tmp_path)
    mtime = 1
    calls = 0

    monkeypatch.setattr(type(client.auth), "state_mtime_ns", property(lambda _: mtime))

    def cookies() -> list[object]:
        return []

    monkeypatch.setattr(client.auth, "cookies", cookies)

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"call": calls})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    assert await client.request("GET", "/api/search") == {"call": 1}
    mtime = 2
    assert await client.request("GET", "/api/search") == {"call": 2}
    assert calls == 2

    async def forbidden(_: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="permission denied")

    await client._http_client.aclose()
    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(forbidden))
    with pytest.raises(ToolError, match="permissions"):
        await client.request("GET", "/api/other")
    assert client._query_cache == {}
    assert client._datasources is None
    await client.close()


@pytest.mark.asyncio
async def test_auth_state_refresh_does_not_cancel_concurrent_reads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = make_client(tmp_path)
    mtime = 1
    calls = 0
    monkeypatch.setattr(type(client.auth), "state_mtime_ns", property(lambda _: mtime))
    monkeypatch.setattr(client.auth, "cookies", lambda: [])
    started = asyncio.Event()
    release = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        call_number = calls
        if call_number == 1:
            started.set()
            await release.wait()
        return httpx.Response(200, json={"call": call_number, "path": request.url.path})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    slow = asyncio.create_task(client.request("GET", "/api/same"))
    await started.wait()
    mtime = 2
    refreshed = await client.request("GET", "/api/same")
    release.set()
    assert await slow == {"call": 1, "path": "/api/same"}
    assert refreshed == {"call": 2, "path": "/api/same"}
    assert calls == 2
    await client.close()


@pytest.mark.asyncio
async def test_rotated_cookie_is_persisted_and_used_on_next_request(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    write_state(
        client.config.state_path,
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "session-value",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                },
                {
                    "name": "other",
                    "value": "retain",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                },
            ]
        },
    )
    seen: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["cookie"])
        headers = {"set-cookie": "grafana_session=rotated; Path=/; Secure"}
        return httpx.Response(200, headers=headers if len(seen) == 1 else {}, json={"ok": True})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await client.request("GET", "/api/one")
    await client.request("GET", "/api/two")

    state = json.loads(client.config.state_path.read_text())
    values = {item["name"]: item["value"] for item in state["cookies"]}
    assert values == {"grafana_session": "rotated", "other": "retain"}
    assert stat.S_IMODE(client.config.state_path.stat().st_mode) == 0o600
    assert "grafana_session=session-value" in seen[0]
    assert "grafana_session=rotated" in seen[1]
    await client.close()


@pytest.mark.asyncio
async def test_unscoped_response_cookie_is_not_persisted(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    write_state(
        client.config.state_path,
        {
            "cookies": [
                {
                    "name": "grafana_session",
                    "value": "session-value",
                    "domain": "grafana.example.com",
                    "path": "/",
                    "secure": True,
                    "expires": -1,
                }
            ]
        },
    )

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"set-cookie": "grafana_session=foreign; Domain=login.example.com; Path=/"},
            json={"ok": True},
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await client.request("GET", "/api/search")
    assert "foreign" not in client.config.state_path.read_text()
    await client.close()


@pytest.mark.asyncio
async def test_self_cookie_write_preserves_cache_and_unrelated_inflight(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    client._cache("GET:cached", "/api/search", {"cached": True})
    client._datasources = (float("inf"), [{"uid": "ds"}])
    unrelated = asyncio.create_task(asyncio.sleep(1))
    client._inflight["unrelated"] = unrelated

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"set-cookie": "grafana_session=rotated; Path=/"}, json={"ok": True}
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await client.request("GET", "/api/search")
    await client.request("GET", "/api/other")
    assert client._cached("GET:cached") == {"cached": True}
    assert client._datasources is not None
    assert not unrelated.cancelled()
    unrelated.cancel()
    await asyncio.gather(unrelated, return_exceptions=True)
    await client.close()


@pytest.mark.asyncio
async def test_cookie_persistence_failure_does_not_fail_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = make_client(tmp_path)
    monkeypatch.setattr(
        "grafana_lite_mcp.client.write_state", lambda *_: (_ for _ in ()).throw(OSError())
    )

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, headers={"set-cookie": "grafana_session=rotated; Path=/"}, json={"ok": True}
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    assert await client.request("GET", "/api/search") == {"ok": True}
    await client.close()


@pytest.mark.asyncio
async def test_concurrent_rotations_preserve_each_cookie(tmp_path: Path) -> None:
    client = make_client(tmp_path)

    async def handler(request: httpx.Request) -> httpx.Response:
        name = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(
            200, headers={"set-cookie": f"{name}=value; Path=/"}, json={"ok": name}
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await asyncio.gather(client.request("GET", "/api/first"), client.request("GET", "/api/second"))
    state = json.loads(client.config.state_path.read_text())
    assert {item["name"]: item["value"] for item in state["cookies"]} == {
        "first": "value",
        "second": "value",
    }
    await client.close()


@pytest.mark.asyncio
async def test_late_rotation_cannot_overwrite_refreshed_login(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    cookie = {
        "name": "grafana_session",
        "value": "old",
        "domain": "grafana.example.com",
        "path": "/",
        "secure": True,
        "expires": -1,
    }
    write_state(client.config.state_path, {"cookies": [cookie]})
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            assert request.headers["cookie"] == "grafana_session=old"
            # Another process completes login while this old request is in flight.
            write_state(client.config.state_path, {"cookies": [{**cookie, "value": "new-login"}]})
            return httpx.Response(
                200,
                headers={"set-cookie": "grafana_session=stale-rotation; Path=/; Secure"},
                json={"id": 1},
            )
        assert request.headers["cookie"] == "grafana_session=new-login"
        return httpx.Response(200, json={"id": 2})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    assert await client.request("GET", "/api/user") == {"id": 1}
    assert json.loads(client.config.state_path.read_text())["cookies"][0]["value"] == "new-login"
    # Mtime reload also invalidates the old response cached by the in-flight request.
    assert await client.request("GET", "/api/user") == {"id": 2}
    assert calls == 2
    await client.close()


@pytest.mark.asyncio
async def test_two_clients_do_not_regress_same_cookie_rotation(tmp_path: Path) -> None:
    first, second = make_client(tmp_path), make_client(tmp_path)
    cookie = {
        "name": "grafana_session",
        "value": "old",
        "domain": "grafana.example.com",
        "path": "/",
        "secure": True,
        "expires": -1,
    }
    write_state(first.config.state_path, {"cookies": [cookie]})
    sent = first.auth.cookies()
    response = httpx.Response(
        200,
        headers={"set-cookie": "grafana_session=first-rotation; Path=/; Secure"},
    )
    await first._persist_response_cookies(response, sent)
    response = httpx.Response(
        200,
        headers={"set-cookie": "grafana_session=late-rotation; Path=/; Secure"},
    )
    await second._persist_response_cookies(response, sent)
    assert (
        json.loads(first.config.state_path.read_text())["cookies"][0]["value"] == "first-rotation"
    )


@pytest.mark.asyncio
async def test_busy_cookie_write_lock_skips_rotation_without_failing_read(tmp_path: Path) -> None:
    from grafana_lite_mcp.storage_state import state_lock

    client = make_client(tmp_path)

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"set-cookie": "grafana_session=rotated; Path=/"},
            json={"id": 1},
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with state_lock(client.config.state_path, "write"):
        assert await client.request("GET", "/api/user") == {"id": 1}
    assert not client.config.state_path.exists()
    await client.close()


@pytest.mark.asyncio
async def test_invalid_json_is_not_confirmed_session_expiry(tmp_path: Path) -> None:
    client = make_client(tmp_path)

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="{broken", headers={"content-type": "application/json"})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError) as raised:
        await client.request("GET", "/api/user")
    assert raised.value.error_code == "UPSTREAM_ERROR"
    await client.close()


@pytest.mark.asyncio
async def test_invalid_state_during_401_is_not_confirmed_session_expiry(tmp_path: Path) -> None:
    client = make_client(tmp_path)

    async def handler(_: httpx.Request) -> httpx.Response:
        client.config.state_path.write_text("{broken")
        client.config.state_path.chmod(0o600)
        return httpx.Response(401)

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError) as raised:
        await client.request("GET", "/api/user")
    assert raised.value.error_code == "AUTH_INVALID_STATE"
    await client.close()


@pytest.mark.asyncio
async def test_datasource_route_mode_caches_proxy_after_resources_404(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    seen_paths: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if "/resources/" in request.url.path:
            return httpx.Response(404)
        return httpx.Response(200, json={"ok": True, "path": request.url.path})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    first = await client.datasource_request("loki-1", "/loki/api/v1/labels", {})
    second = await client.datasource_request(
        "loki-1", "/loki/api/v1/series", {"match[]": "{a='1'}"}
    )
    assert first["ok"] is True
    assert second["ok"] is True
    assert seen_paths == [
        "/api/datasources/uid/loki-1/resources/loki/api/v1/labels",
        "/api/datasources/proxy/uid/loki-1/loki/api/v1/labels",
        "/api/datasources/proxy/uid/loki-1/loki/api/v1/series",
    ]
    await client.close()


@pytest.mark.asyncio
async def test_datasources_falls_back_to_frontend_settings_on_403_and_matches_substring(
    tmp_path: Path,
) -> None:
    client = make_client(tmp_path)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/datasources":
            return httpx.Response(403, text="forbidden")
        if request.url.path == "/api/frontend/settings":
            return httpx.Response(
                200,
                json={
                    "datasources": {
                        "-- Grafana --": {
                            "uid": "grafana",
                            "name": "-- Grafana --",
                            "type": "grafana",
                        },
                        "Mimir Prod US": {
                            "uid": "mimir-us",
                            "name": "Mimir Prod US",
                            "type": "prometheus",
                        },
                    }
                },
            )
        return httpx.Response(404)

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    items = await client.datasources()
    assert items == [{"uid": "mimir-us", "name": "Mimir Prod US", "type": "prometheus"}]
    matched = await client.datasource(None, "prod us", None)
    assert matched["uid"] == "mimir-us"
    await client.close()


@pytest.mark.asyncio
async def test_query_ds_posts_json_payload(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    captured: dict[str, object] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content.decode())
        return httpx.Response(200, json={"results": {"A": {"status": 200}}})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    res = await client.query_ds([{"refId": "A", "expr": "up"}], 1000, 2000)
    assert res == {"results": {"A": {"status": 200}}}
    assert captured == {
        "method": "POST",
        "path": "/api/ds/query",
        "body": {"queries": [{"refId": "A", "expr": "up"}], "from": "1000", "to": "2000"},
    }


def _auto_refresh_client(tmp_path: Path, *, state_cookie: str | None = "stale") -> GrafanaClient:
    state_path = tmp_path / "state.json"
    if state_cookie is not None:
        write_state(
            state_path,
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": state_cookie,
                        "domain": "grafana.example.com",
                        "path": "/",
                        "secure": True,
                        "expires": -1,
                    }
                ]
            },
        )
    return GrafanaClient(
        Config(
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
            auto_refresh=True,
        )
    )


@pytest.mark.asyncio
async def test_client_auto_refreshes_on_401_and_retries_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _auto_refresh_client(tmp_path)
    refresh_calls: list[dict[str, object]] = []
    seen_cookies: list[str] = []

    async def fake_login(
        refresh: bool,
        idp_hosts: list[str],
        *,
        persistent_profile: bool = False,
        headless_first: bool = False,
    ) -> int:
        refresh_calls.append(
            {
                "refresh": refresh,
                "persistent_profile": persistent_profile,
                "headless_first": headless_first,
            }
        )
        write_state(
            client.config.state_path,
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "fresh",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "secure": True,
                        "expires": -1,
                    }
                ]
            },
        )
        return 0

    async def handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        seen_cookies.append(cookie)
        if "fresh" in cookie:
            return httpx.Response(200, json={"id": 1})
        return httpx.Response(401)

    monkeypatch.setattr("grafana_lite_mcp.cli._auth_login", fake_login)
    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    result = await client.request("GET", "/api/user")
    assert result == {"id": 1}
    assert refresh_calls == [{"refresh": True, "persistent_profile": True, "headless_first": True}]
    assert seen_cookies == ["grafana_session=stale", "grafana_session=fresh"]
    await client.close()


@pytest.mark.asyncio
async def test_client_auto_refreshes_when_local_state_missing_and_coalesces_concurrent_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _auto_refresh_client(tmp_path, state_cookie=None)
    login_count = 0

    async def fake_login(*_args: object, **_kwargs: object) -> int:
        nonlocal login_count
        login_count += 1
        await asyncio.sleep(0.05)
        write_state(
            client.config.state_path,
            {
                "cookies": [
                    {
                        "name": "grafana_session",
                        "value": "fresh",
                        "domain": "grafana.example.com",
                        "path": "/",
                        "secure": True,
                        "expires": -1,
                    }
                ]
            },
        )
        return 0

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"path": request.url.path})

    monkeypatch.setattr("grafana_lite_mcp.cli._auth_login", fake_login)
    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    r1, r2 = await asyncio.gather(
        client.request("GET", "/api/user"),
        client.request("GET", "/api/org"),
    )
    assert login_count == 1
    assert r1 == {"path": "/api/user"}
    assert r2 == {"path": "/api/org"}
    await client.close()


@pytest.mark.asyncio
async def test_client_auto_refresh_timeout_reports_refresh_in_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _auto_refresh_client(tmp_path)
    release = asyncio.Event()

    async def slow_login(*_args: object, **_kwargs: object) -> int:
        await release.wait()
        return 0

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    monkeypatch.setattr("grafana_lite_mcp.cli._auth_login", slow_login)
    original_try = client.try_auto_refresh
    monkeypatch.setattr(client, "try_auto_refresh", lambda timeout=0.05: original_try(timeout=0.05))
    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with pytest.raises(ToolError) as raised:
        await client.request("GET", "/api/user")
    assert raised.value.error_code == "AUTH_EXPIRED"
    assert raised.value.details.get("refresh_in_progress") is True
    assert "SSO/MFA" in raised.value.hint
    release.set()
    await client.close()

    await client.close()


@pytest.mark.asyncio
async def test_datasource_auto_resolves_default_and_sole_type_and_rejects_ambiguous(
    tmp_path: Path,
) -> None:
    client = make_client(tmp_path)
    datasources = [
        {"uid": "prom-1", "name": "Prom Secondary", "type": "prometheus", "isDefault": False},
        {"uid": "prom-default", "name": "Prom Main", "type": "prometheus", "isDefault": True},
        {"uid": "loki-only", "name": "Loki Logs", "type": "loki", "isDefault": False},
    ]

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=datasources)

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    with pytest.raises(ToolError, match="not both"):
        await client.datasource("prom-1", "Prom Secondary", "prometheus")

    resolved_prom = await client.datasource(None, None, "prometheus")
    assert resolved_prom["uid"] == "prom-default"

    resolved_loki = await client.datasource(None, None, "loki")
    assert resolved_loki["uid"] == "loki-only"

    with pytest.raises(ToolError) as missing_err:
        await client.datasource(None, None, "tempo")
    assert missing_err.value.error_code == "DATASOURCE_NOT_FOUND"

    datasources[1]["isDefault"] = False
    client._datasources = None
    client._query_cache.clear()
    with pytest.raises(ToolError, match="Multiple datasources match"):
        await client.datasource(None, None, "prometheus")
    await client.close()


@pytest.mark.asyncio
async def test_tempo_llm_json_redacts_credential_attributes(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    payload = {
        "traceID": "abc123",
        "spans": [
            {
                "name": "GET /api/data",
                "attributes": {
                    "http.method": "GET",
                    "http.request.header.authorization": "Bearer secret-token",
                    "http.request.header.cookie": "grafana_session=secret-cookie",
                },
            }
        ],
    }

    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=payload,
            headers={"content-type": "application/vnd.grafana.llm+json"},
        )

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    result = await client.request(
        "GET",
        "/api/datasources/uid/tempo/resources/api/traces/abc123",
        headers={"Accept": "application/vnd.grafana.llm, application/json"},
    )
    assert result["format"] == "llm"
    attrs = result["content"]["spans"][0]["attributes"]
    assert attrs["http.method"] == "GET"
    assert attrs["http.request.header.authorization"] == "[REDACTED]"
    assert attrs["http.request.header.cookie"] == "[REDACTED]"
    await client.close()


@pytest.mark.asyncio
async def test_inflight_get_after_cache_clear_does_not_populate_cache(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def handler(_: httpx.Request) -> httpx.Response:
        entered.set()
        await release.wait()
        return httpx.Response(200, json={"stale": True})

    client._http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    caller = asyncio.create_task(client.request("GET", "/api/user"))
    await entered.wait()
    client._clear_cached_state(drop_inflight=True)
    caller.cancel()
    with pytest.raises(asyncio.CancelledError):
        await caller
    release.set()
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert client._query_cache == {}
    await client.close()


@pytest.mark.asyncio
@respx.mock
async def test_per_call_org_id_header_and_cache_isolation(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    org_headers: list[tuple[str, str | None]] = []

    def record(request: httpx.Request) -> httpx.Response:
        org_headers.append((request.url.path, request.headers.get("X-Grafana-Org-Id")))
        if request.url.path == "/api/datasources":
            org = request.headers.get("X-Grafana-Org-Id") or "default"
            return httpx.Response(
                200,
                json=[{"uid": f"prom-{org}", "name": f"Prom {org}", "type": "prometheus"}],
            )
        if request.url.path == "/api/render/panel":
            return httpx.Response(200, content=b"\x89PNG", headers={"content-type": "image/png"})
        return httpx.Response(200, json={"ok": True})

    respx.route(host="grafana.example.com").mock(side_effect=record)

    assert await client.request("GET", "/api/health", org_id=2) == {"ok": True}
    assert await client.request_bytes("/api/render/panel", org_id="3") == (
        b"\x89PNG",
        "image/png",
    )
    default_ds = await client.datasources()
    org2_ds = await client.datasources(org_id=2)
    org3_ds = await client.datasource(None, None, "prometheus", org_id="3")
    await client.datasource_request("prom-4", "/api/v1/query", {"query": "up"}, org_id=4)
    await client.query_ds([{"refId": "A", "expr": "up"}], 1000, 2000, org_id="5")

    assert default_ds[0]["uid"] == "prom-default"
    assert org2_ds[0]["uid"] == "prom-2"
    assert org3_ds["uid"] == "prom-3"
    assert ("/api/health", "2") in org_headers
    assert ("/api/render/panel", "3") in org_headers
    assert ("/api/datasources", None) in org_headers
    assert ("/api/datasources", "2") in org_headers
    assert ("/api/datasources", "3") in org_headers
    assert ("/api/datasources/uid/prom-4/resources/api/v1/query", "4") in org_headers
    assert ("/api/ds/query", "5") in org_headers

    # Cached default org datasource list is untouched by org-scoped calls.
    assert client._datasources is not None
    assert client._datasources[1][0]["uid"] == "prom-default"

    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_org_id", ["abc", 0, -1, True])
async def test_invalid_org_id_raises_invalid_input(tmp_path: Path, bad_org_id: str | int) -> None:
    client = make_client(tmp_path)
    with pytest.raises(ToolError) as exc_req:
        await client.request("GET", "/api/health", org_id=bad_org_id)
    assert exc_req.value.error_code == "INVALID_INPUT"

    with pytest.raises(ToolError) as exc_bytes:
        await client.request_bytes("/api/render/panel", org_id=bad_org_id)
    assert exc_bytes.value.error_code == "INVALID_INPUT"

    with pytest.raises(ToolError) as exc_ds:
        await client.datasources(org_id=bad_org_id)
    assert exc_ds.value.error_code == "INVALID_INPUT"
    await client.close()


@pytest.mark.asyncio
@respx.mock
async def test_ambiguous_datasource_substring_lists_candidates(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    respx.get("https://grafana.example.com/api/datasources").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"uid": "mimir-us", "name": "Mimir Prod US", "type": "prometheus"},
                {"uid": "mimir-eu", "name": "Mimir Prod EU", "type": "prometheus"},
            ],
        )
    )

    with pytest.raises(ToolError) as raised:
        await client.datasource(None, "mimir prod", "prometheus")
    assert raised.value.error_code == "INVALID_INPUT"
    assert "Mimir Prod US (mimir-us)" in str(raised.value)
    assert "Mimir Prod EU (mimir-eu)" in str(raised.value)
    await client.close()


@pytest.mark.asyncio
@respx.mock
async def test_request_bytes_returns_binary_and_rejects_invalid_usage(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00"
    respx.get("https://grafana.example.com/render/d-solo/abc").mock(
        return_value=httpx.Response(
            200,
            content=png_bytes,
            headers={"content-type": "image/png"},
        )
    )
    respx.get("https://grafana.example.com/render/huge").mock(
        return_value=httpx.Response(200, content=b"x" * (MAX_BYTES + 1))
    )

    data, content_type = await client.request_bytes("/render/d-solo/abc")
    assert data == png_bytes
    assert content_type == "image/png"

    with pytest.raises(ToolError) as exc_size:
        await client.request_bytes("/render/huge")
    assert exc_size.value.error_code == "TRUNCATED"

    with pytest.raises(ToolError) as exc_method:
        await client.request("DELETE", "/api/dashboards/uid/abc")
    assert exc_method.value.error_code == "FORBIDDEN"

    with pytest.raises(ToolError) as exc_org:
        await client.request_bytes("/render/d-solo/abc", org_id=0)
    assert exc_org.value.error_code == "INVALID_INPUT"
    await client.close()


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize(
    "content_type",
    ["text/plain; charset=utf-8", "application/vnd.grafana.llm"],
)
async def test_tempo_llm_non_json_text_response(tmp_path: Path, content_type: str) -> None:
    client = make_client(tmp_path)
    text_body = "Trace summary: 3 spans, 120ms total"
    respx.get("https://grafana.example.com/api/datasources/uid/tempo/resources/api/traces/1").mock(
        return_value=httpx.Response(
            200,
            text=text_body,
            headers={"content-type": content_type},
        )
    )

    result = await client.request(
        "GET",
        "/api/datasources/uid/tempo/resources/api/traces/1",
        headers={"Accept": "application/vnd.grafana.llm"},
    )
    assert result == {"format": "llm", "content": text_body}
    await client.close()


@pytest.mark.asyncio
@respx.mock
async def test_inflight_get_dedup_caches_once_with_wire_byte_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = make_client(tmp_path)
    raw_body = b'{  "items" :  [  1 ,  2 ,  3  ]  }'
    http_calls = 0

    async def slow_handler(_: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        await asyncio.sleep(0.02)
        return httpx.Response(
            200,
            content=raw_body,
            headers={"content-type": "application/json"},
        )

    respx.get("https://grafana.example.com/api/search").mock(side_effect=slow_handler)

    cache_calls: list[int | None] = []
    original_cache = client._cache

    def spy_cache(
        cache_key: str,
        path: str,
        value: object,
        *,
        copy_value: bool = True,
        size_bytes: int | None = None,
    ) -> None:
        cache_calls.append(size_bytes)
        original_cache(cache_key, path, value, copy_value=copy_value, size_bytes=size_bytes)

    monkeypatch.setattr(client, "_cache", spy_cache)

    r1, r2 = await asyncio.gather(
        client.request("GET", "/api/search"),
        client.request("GET", "/api/search"),
    )
    assert r1 == r2 == {"items": [1, 2, 3]}
    assert http_calls == 1
    assert cache_calls == [len(raw_body)]
    assert client._cache_bytes == len(raw_body)
    await client.close()
