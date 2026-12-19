from __future__ import annotations

import asyncio
import copy
import json
import logging
import time
from collections import OrderedDict
from contextvars import ContextVar
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urlencode, urljoin

import httpx

from .auth import AuthManager
from .config import Config
from .cookies import Cookie, extract_cookies
from .models import ToolError
from .security import redact, redact_url
from .storage_state import read_state, state_lock, write_state

LOG = logging.getLogger(__name__)
MAX_BYTES = 10_000_000
MAX_CACHE_ENTRIES = 64
MAX_CACHE_BYTES = 32 * 1_000_000
MAX_CONNECTIONS = 20
MAX_KEEPALIVE_CONNECTIONS = 10
_request_deadline: ContextVar[float | None] = ContextVar("request_deadline", default=None)


def normalize_org_id(org_id: str | int | None) -> str | None:
    if org_id is None:
        return None
    if isinstance(org_id, bool):
        raise ToolError(
            "INVALID_INPUT",
            "Invalid Grafana org_id.",
            "Provide a positive integer org_id.",
        )
    text = str(org_id).strip()
    if not text.isdigit() or int(text) < 1:
        raise ToolError(
            "INVALID_INPUT",
            "Invalid Grafana org_id.",
            "Provide a positive integer org_id.",
        )
    return text


class _ResponseTooLarge(Exception):
    pass


class GrafanaClient:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.auth = AuthManager(config)
        self._datasources: tuple[float, list[dict[str, Any]]] | None = None
        self._datasource_route_mode: dict[str, str] = {}
        self._query_cache: OrderedDict[str, tuple[float, int, Any]] = OrderedDict()
        self._cache_bytes = 0
        self._cache_generation = 0
        self._inflight: dict[str, asyncio.Task[Any]] = {}
        self._http_client: httpx.AsyncClient | None = None
        self._client_lock: asyncio.Lock | None = None
        self._cookie_persist_lock: asyncio.Lock | None = None
        self._last_state_mtime_ns: int | None = None
        self._keepalive_task: asyncio.Task[None] | None = None
        self._refresh_task: asyncio.Task[int] | None = None

    async def __aenter__(self) -> GrafanaClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def close(self) -> None:
        """Close pooled connections without creating a client when unused."""
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            await asyncio.gather(self._keepalive_task, return_exceptions=True)
            self._keepalive_task = None
        if self._refresh_task is not None:
            self._refresh_task.cancel()
            await asyncio.gather(self._refresh_task, return_exceptions=True)
            self._refresh_task = None
        self._clear_cached_state(cancel_inflight=True)
        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    def _ensure_keepalive(self) -> None:
        interval = self.config.keepalive_interval_seconds
        if interval <= 0 or self.config.token:
            return
        if self._keepalive_task is None or self._keepalive_task.done():
            self._keepalive_task = asyncio.create_task(self._background_keepalive(interval))

    async def _background_keepalive(self, interval: float) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                await self.request("GET", "/api/user", auto_refresh=False)
            except ToolError:
                pass

    async def try_auto_refresh(self, timeout: float = 25.0) -> tuple[bool, bool]:
        """Run single-flight SSO refresh; returns (refreshed, in_progress)."""
        if self.config.token:
            return False, False
        from .cli import _auth_login

        if self._refresh_task is None or self._refresh_task.done():
            self._refresh_task = asyncio.create_task(
                _auth_login(
                    refresh=True,
                    idp_hosts=[],
                    persistent_profile=True,
                    headless_first=True,
                )
            )
        task = self._refresh_task
        try:
            rc = await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
            return rc == 0, False
        except TimeoutError:
            return False, True
        except Exception:
            return False, False

    def _refresh_in_progress_error(self) -> ToolError:
        return ToolError(
            "AUTH_EXPIRED",
            "Grafana session expired; browser sign-in is in progress.",
            "Complete SSO/MFA in the opened browser window, then retry.",
            {
                "storage_state_path": str(self.config.state_path),
                "grafana_host": self.config.host,
                "refresh_in_progress": True,
            },
        )

    def _url(self, path: str, query: dict[str, Any] | None = None) -> str:
        url = urljoin(self.config.url, path.lstrip("/"))
        if query:
            values = {
                key: value for key, value in query.items() if value is not None and value != []
            }
            if values:
                url = f"{url}?{urlencode(values, doseq=True)}"
        return url

    async def _http(self) -> httpx.AsyncClient:
        if self._http_client is None:
            if self._client_lock is None:
                self._client_lock = asyncio.Lock()
            async with self._client_lock:
                if self._http_client is None:
                    self._http_client = httpx.AsyncClient(
                        follow_redirects=False,
                        limits=httpx.Limits(
                            max_connections=MAX_CONNECTIONS,
                            max_keepalive_connections=MAX_KEEPALIVE_CONNECTIONS,
                        ),
                    )
        return self._http_client

    def _clear_cached_state(
        self, *, cancel_inflight: bool = False, drop_inflight: bool = False
    ) -> None:
        self._cache_generation += 1
        self._datasources = None
        self._datasource_route_mode.clear()
        self._query_cache.clear()
        self._cache_bytes = 0
        if cancel_inflight:
            current = asyncio.current_task()
            for task in self._inflight.values():
                if task is not current:
                    task.cancel()
            self._inflight.clear()
        elif drop_inflight:
            self._inflight.clear()

    def _cache_ttl(self, path: str) -> float:
        if path == "/api/datasources":
            return 60
        if path in {"/api/health", "/api/user"}:
            return 5
        if path.startswith("/api/dashboards/") or path.startswith("/api/folders"):
            return 30
        return 15

    def _cached(self, cache_key: str) -> Any | None:
        cached = self._query_cache.get(cache_key)
        if cached is None:
            return None
        expires_at, size, value = cached
        if expires_at <= time.monotonic():
            self._query_cache.pop(cache_key)
            self._cache_bytes -= size
            return None
        self._query_cache.move_to_end(cache_key)
        return copy.deepcopy(value)

    def _cache(
        self,
        cache_key: str,
        path: str,
        value: Any,
        *,
        copy_value: bool = True,
        size_bytes: int | None = None,
    ) -> None:
        stored = copy.deepcopy(value) if copy_value else value
        size = (
            size_bytes
            if size_bytes is not None
            else len(json.dumps(stored, separators=(",", ":"), default=str).encode())
        )
        if size > MAX_CACHE_BYTES:
            return
        old = self._query_cache.pop(cache_key, None)
        if old is not None:
            self._cache_bytes -= old[1]
        while self._query_cache and (
            len(self._query_cache) >= MAX_CACHE_ENTRIES
            or self._cache_bytes + size > MAX_CACHE_BYTES
        ):
            _, (_, removed_size, _) = self._query_cache.popitem(last=False)
            self._cache_bytes -= removed_size
        self._query_cache[cache_key] = (time.monotonic() + self._cache_ttl(path), size, stored)
        self._cache_bytes += size

    def _refresh_auth_state(self) -> list[Cookie]:
        if self.config.token:
            return []
        cookies = self.auth.cookies()
        if self._last_state_mtime_ns != self.auth.state_mtime_ns:
            # New calls use refreshed cookies; existing reads may safely finish with
            # their request-local cookie snapshot.
            self._clear_cached_state(drop_inflight=True)
            self._last_state_mtime_ns = self.auth.state_mtime_ns
        return cookies

    def _response_cookies(self, response: httpx.Response) -> list[Cookie]:
        candidates: list[dict[str, object]] = []
        for header in response.headers.get_list("set-cookie"):
            parsed = SimpleCookie()
            parsed.load(header)
            for morsel in parsed.values():
                expires = -1.0
                if morsel["max-age"]:
                    try:
                        expires = time.time() + float(morsel["max-age"])
                    except ValueError:
                        pass
                elif morsel["expires"]:
                    try:
                        expires = parsedate_to_datetime(morsel["expires"]).timestamp()
                    except (TypeError, ValueError):
                        pass
                candidates.append(
                    {
                        "name": morsel.key,
                        "value": morsel.value,
                        "domain": morsel["domain"] or self.config.host,
                        "path": morsel["path"] or "/",
                        "secure": bool(morsel["secure"]),
                        "expires": expires,
                    }
                )
        return extract_cookies({"cookies": candidates}, self.config.url)

    @staticmethod
    def _cookie_key(cookie: Cookie) -> tuple[str, str, str]:
        return cookie.name, cookie.domain.lstrip(".").lower(), cookie.path

    @staticmethod
    def _cookie_content(cookie: Cookie) -> dict[str, object]:
        return {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain,
            "path": cookie.path,
            "secure": cookie.secure,
            "expires": cookie.expires,
        }

    def _persist_response_cookies_sync(
        self, rotated: list[Cookie], sent_cookies: list[Cookie]
    ) -> int | None:
        with state_lock(self.config.state_path, "write"):
            state = (
                read_state(self.config.state_path)
                if self.config.state_path.exists(follow_symlinks=False)
                else {"cookies": []}
            )
            existing = state.get("cookies")
            cookies = existing if isinstance(existing, list) else []
            replacements = {self._cookie_key(cookie): cookie for cookie in rotated}
            current_values = self._cookie_values(extract_cookies(state, self.config.url))
            sent_values = self._cookie_values(sent_cookies)
            # Reject late responses from an old session, but retain independent
            # cookie rotations from concurrent reads of the same session.
            session_keys = {
                key for key in current_values if key[0] == self.config.session_cookie_name
            }
            if any(current_values[key] != sent_values.get(key) for key in session_keys):
                return None
            replacements = {
                key: cookie
                for key, cookie in replacements.items()
                if current_values.get(key) == sent_values.get(key)
                or (not existing and key not in current_values)
            }
            if not replacements:
                return None
            merged: list[object] = []
            replaced: set[tuple[str, str, str]] = set()
            for item in cookies:
                if not isinstance(item, dict):
                    merged.append(item)
                    continue
                applicable = extract_cookies({"cookies": [item]}, self.config.url)
                if applicable and (key := self._cookie_key(applicable[0])) in replacements:
                    merged.append(self._cookie_content(replacements[key]))
                    replaced.add(key)
                else:
                    merged.append(item)
            merged.extend(
                self._cookie_content(cookie)
                for key, cookie in replacements.items()
                if key not in replaced
            )
            state["cookies"] = merged
            write_state(self.config.state_path, state)
            return self.config.state_path.stat().st_mtime_ns

    async def _persist_response_cookies(
        self, response: httpx.Response, sent_cookies: list[Cookie]
    ) -> None:
        rotated = self._response_cookies(response)
        if not rotated:
            return
        if self.config.state_path.exists(follow_symlinks=False) and sent_cookies:
            sent_by_key = {self._cookie_key(cookie): cookie for cookie in sent_cookies}
            if all(sent_by_key.get(self._cookie_key(cookie)) == cookie for cookie in rotated):
                return
        if self._cookie_persist_lock is None:
            self._cookie_persist_lock = asyncio.Lock()
        try:
            async with self._cookie_persist_lock:
                new_mtime_ns = await asyncio.to_thread(
                    self._persist_response_cookies_sync, rotated, sent_cookies
                )
                if new_mtime_ns is not None:
                    self._last_state_mtime_ns = new_mtime_ns
        except (OSError, ToolError) as error:
            code = error.error_code if isinstance(error, ToolError) else type(error).__name__
            LOG.warning("Could not persist refreshed Grafana session state (%s).", code)

    def _remaining_timeout(self, deadline: float | None) -> float:
        remaining = self.config.timeout_seconds if deadline is None else deadline - time.monotonic()
        if remaining <= 0:
            raise ToolError(
                "TIMEOUT", "Grafana request timed out.", "Use a narrower query or try again."
            )
        return remaining

    @staticmethod
    def _cookie_values(cookies: list[Cookie]) -> dict[tuple[str, str, str], str]:
        return {
            (item.name, item.domain.lstrip(".").lower(), item.path): item.value for item in cookies
        }

    async def _prepare_cookies(self, *, use_auto_refresh: bool) -> list[Cookie]:
        try:
            return self._refresh_auth_state()
        except ToolError as error:
            if (
                use_auto_refresh
                and not self.config.token
                and error.error_code in {"AUTH_EXPIRED", "AUTH_MISSING"}
            ):
                refreshed, in_progress = await self.try_auto_refresh()
                if refreshed:
                    self.auth.reload_cookies()
                    return self._refresh_auth_state()
                if in_progress:
                    raise self._refresh_in_progress_error() from error
            raise

    @staticmethod
    def _merge_org_header(
        headers: dict[str, str] | None, org_id: str | int | None
    ) -> dict[str, str] | None:
        normalized = normalize_org_id(org_id)
        if normalized is None:
            return headers
        merged = dict(headers) if headers else {}
        merged["X-Grafana-Org-Id"] = normalized
        return merged

    async def request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: Any = None,
        form_body: bool = False,
        headers: dict[str, str] | None = None,
        org_id: str | int | None = None,
        deadline: float | None = None,
        auto_refresh: bool | None = None,
    ) -> Any:
        if method not in {"GET", "POST"}:
            raise ToolError(
                "FORBIDDEN",
                "Only permitted read methods may be used.",
                "Use a supported read operation.",
            )
        use_auto_refresh = self.config.auto_refresh if auto_refresh is None else auto_refresh
        merged_headers = self._merge_org_header(headers, org_id)
        cookies = await self._prepare_cookies(use_auto_refresh=use_auto_refresh)
        url = self._url(path, query)
        header_key = (
            ""
            if not merged_headers
            else ":" + "&".join(f"{k.lower()}={v}" for k, v in sorted(merged_headers.items()))
        )
        cache_key = f"{method}:{url}{header_key}"
        effective_deadline = deadline if deadline is not None else _request_deadline.get()
        if method != "GET":
            return await self._request_uncached(
                method,
                path,
                url,
                cookies,
                body,
                form_body,
                effective_deadline,
                extra_headers=merged_headers,
                auto_refresh=use_auto_refresh,
            )
        cached = self._cached(cache_key)
        if cached is not None:
            return cached
        task = self._inflight.get(cache_key)
        if task is None:
            cache_generation = self._cache_generation

            async def _fetch_and_cache() -> Any:
                value, raw_size = await self._request_uncached_with_size(
                    method,
                    path,
                    url,
                    cookies,
                    body,
                    form_body,
                    effective_deadline,
                    extra_headers=merged_headers,
                    auto_refresh=use_auto_refresh,
                )
                if self._cache_generation == cache_generation:
                    self._cache(cache_key, path, value, copy_value=False, size_bytes=raw_size)
                return value

            task = asyncio.create_task(_fetch_and_cache())
            self._inflight[cache_key] = task

            def cleanup(done: asyncio.Task[Any]) -> None:
                if self._inflight.get(cache_key) is done:
                    self._inflight.pop(cache_key, None)

            task.add_done_callback(cleanup)
        result = await asyncio.shield(task)
        return copy.deepcopy(result)

    async def request_bytes(
        self,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        accept: str = "image/png",
        org_id: str | int | None = None,
        deadline: float | None = None,
        auto_refresh: bool | None = None,
    ) -> tuple[bytes, str]:
        """Read-only GET returning raw bytes and content-type (e.g. server-side PNG rendering)."""
        use_auto_refresh = self.config.auto_refresh if auto_refresh is None else auto_refresh
        merged_headers = self._merge_org_header({"Accept": accept}, org_id)
        cookies = await self._prepare_cookies(use_auto_refresh=use_auto_refresh)
        url = self._url(path, query)
        effective_deadline = deadline if deadline is not None else _request_deadline.get()
        response, content, sent_cookies = await self._send_raw(
            "GET",
            path,
            url,
            cookies,
            None,
            False,
            effective_deadline,
            extra_headers=merged_headers,
            auto_refresh=use_auto_refresh,
        )
        if not self.config.token:
            await self._persist_response_cookies(response, sent_cookies)
            self._ensure_keepalive()
        return content, response.headers.get("content-type", "")

    async def _send_raw(
        self,
        method: str,
        path: str,
        url: str,
        cookies: list[Cookie],
        body: Any,
        form_body: bool,
        deadline: float | None,
        *,
        extra_headers: dict[str, str] | None = None,
        allow_auth_retry: bool = True,
        auto_refresh: bool = False,
    ) -> tuple[httpx.Response, bytes, list[Cookie]]:
        # Explicit request-local cookies override httpx's pooled cookie jar, which
        # may contain late Set-Cookie values from an older session.
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.config.token:
            headers["Authorization"] = f"Bearer {self.config.token}"
        if cookies:
            headers["Cookie"] = "; ".join(f"{item.name}={item.value}" for item in cookies)
        if self.config.org_id:
            headers["X-Grafana-Org-Id"] = self.config.org_id
        if extra_headers:
            for key, val in extra_headers.items():
                if key.lower() != "cookie":
                    headers[key] = val
        if method == "POST":
            headers.update(
                {
                    "Content-Type": (
                        "application/x-www-form-urlencoded" if form_body else "application/json"
                    ),
                    "Origin": self.config.origin,
                    "Referer": self.config.url,
                }
            )
        started = time.monotonic()
        try:
            timeout = self._remaining_timeout(deadline)
            async with asyncio.timeout(timeout):
                client = await self._http()
                async with client.stream(
                    method,
                    url,
                    headers=headers,
                    data=body if form_body else None,
                    json=None if form_body else body,
                    timeout=httpx.Timeout(timeout),
                ) as response:
                    if response.status_code >= 400 and not response.is_redirect:
                        content = await self._read_capped(response, inspect_only=True)
                    elif response.is_redirect:
                        content = b""
                    else:
                        content = await self._read_capped(response)
        except _ResponseTooLarge as cause:
            raise ToolError(
                "TRUNCATED", "Grafana response exceeded size cap.", "Use a narrower query."
            ) from cause
        except ToolError:
            raise
        except TimeoutError as cause:
            raise ToolError(
                "TIMEOUT", "Grafana request timed out.", "Use a narrower query or try again."
            ) from cause
        except httpx.HTTPError as cause:
            raise ToolError(
                "UPSTREAM_ERROR",
                "Could not reach Grafana.",
                "Check DNS, TLS, and Grafana availability.",
            ) from cause
        LOG.info(
            "grafana request method=%s path=%s status=%s elapsed_ms=%d",
            method,
            path,
            response.status_code,
            (time.monotonic() - started) * 1000,
        )
        if response.is_redirect or response.status_code == 401:
            if allow_auth_retry:
                try:
                    refreshed_cookies = (
                        self.auth.reload_cookies()
                        if self.config.state_path.exists(follow_symlinks=False)
                        else None
                    )
                except ToolError as error:
                    if error.error_code not in {"AUTH_EXPIRED", "AUTH_MISSING"}:
                        raise
                    refreshed_cookies = None
                if refreshed_cookies is not None and self._cookie_values(
                    refreshed_cookies
                ) != self._cookie_values(cookies):
                    try:
                        self._remaining_timeout(deadline)
                    except ToolError:
                        pass
                    else:
                        return await self._send_raw(
                            method,
                            path,
                            url,
                            refreshed_cookies,
                            body,
                            form_body,
                            deadline,
                            extra_headers=extra_headers,
                            allow_auth_retry=False,
                            auto_refresh=False,
                        )
                if auto_refresh and not self.config.token:
                    refreshed, in_progress = await self.try_auto_refresh()
                    if refreshed:
                        refreshed_cookies = self.auth.reload_cookies()
                        self._last_state_mtime_ns = self.auth.state_mtime_ns
                        return await self._send_raw(
                            method,
                            path,
                            url,
                            refreshed_cookies,
                            body,
                            form_body,
                            None,
                            extra_headers=extra_headers,
                            allow_auth_retry=False,
                            auto_refresh=False,
                        )
                    if in_progress:
                        self._clear_cached_state(drop_inflight=True)
                        raise self._refresh_in_progress_error()
            self._clear_cached_state(drop_inflight=True)
            auth_error = ToolError(
                "AUTH_EXPIRED",
                "Grafana session expired or missing.",
                "Call grafana_auth_status(refresh_if_expired=True) or run: "
                "grafana-lite-mcp auth refresh",
                {
                    "storage_state_path": str(self.config.state_path),
                    "grafana_host": self.config.host,
                    "cookie_present": True,
                },
            )
            self.auth.invalidate(auth_error)
            raise auth_error
        if response.status_code == 403:
            self._clear_cached_state()
            if "csrf" in content[:1024].decode(errors="replace").lower():
                self._clear_cached_state(drop_inflight=True)
                csrf_error = ToolError(
                    "CSRF_BLOCKED",
                    "Grafana rejected this read query.",
                    "Confirm exact GRAFANA_URL origin; then run: grafana-lite-mcp auth refresh",
                )
                self.auth.invalidate(csrf_error)
                raise csrf_error
            raise ToolError(
                "FORBIDDEN",
                "Grafana rejected the request.",
                "Check your Grafana permissions.",
            )
        if response.status_code == 404:
            raise ToolError(
                "NOT_FOUND", "Grafana resource was not found.", "Check the UID or path."
            )
        if response.status_code == 429:
            raise ToolError(
                "RATE_LIMITED", "Grafana rate limited this request.", "Wait briefly, then retry."
            )
        if response.status_code in {400, 422}:
            details: dict[str, Any] = {"upstream_status": response.status_code}
            try:
                upstream = redact(json.loads(content))
                if isinstance(upstream, dict):
                    error_type = upstream.get("errorType")
                    if isinstance(error_type, str):
                        details["upstream_error_type"] = error_type
            except json.JSONDecodeError:
                pass
            raise ToolError(
                "INVALID_INPUT",
                "Grafana rejected the query.",
                "Check query syntax, labels, and datasource compatibility.",
                details,
            )
        if response.status_code >= 400:
            raise ToolError(
                "UPSTREAM_ERROR", "Grafana rejected the request.", "Check Grafana availability."
            )
        return response, content, cookies

    async def _request_uncached_with_size(
        self,
        method: str,
        path: str,
        url: str,
        cookies: list[Cookie],
        body: Any,
        form_body: bool,
        deadline: float | None,
        *,
        extra_headers: dict[str, str] | None = None,
        allow_auth_retry: bool = True,
        auto_refresh: bool = False,
    ) -> tuple[Any, int]:
        response, content, sent_cookies = await self._send_raw(
            method,
            path,
            url,
            cookies,
            body,
            form_body,
            deadline,
            extra_headers=extra_headers,
            allow_auth_retry=allow_auth_retry,
            auto_refresh=auto_refresh,
        )
        content_type = response.headers.get("content-type", "").lower()
        accept_header = (extra_headers or {}).get("Accept", "").lower()
        if (
            "application/vnd.grafana.llm" in accept_header
            and "text/html" not in content_type
            and (
                "application/vnd.grafana.llm" in content_type
                or (
                    "application/json" not in content_type and content_type.startswith("text/plain")
                )
            )
        ):
            try:
                parsed_llm = json.loads(content)
            except json.JSONDecodeError:
                result: Any = {
                    "format": "llm",
                    "content": redact_url(content.decode(errors="replace")),
                }
            else:
                result = {"format": "llm", "content": redact(parsed_llm)}
        else:
            try:
                result = redact(json.loads(content))
            except json.JSONDecodeError as error:
                self._clear_cached_state(drop_inflight=True)
                if "text/html" not in content_type:
                    raise ToolError(
                        "UPSTREAM_ERROR",
                        "Grafana returned invalid JSON.",
                        "Check Grafana availability.",
                    ) from error
                expired = ToolError(
                    "AUTH_EXPIRED",
                    "Grafana session expired or missing.",
                    "Run: grafana-lite-mcp auth refresh",
                )
                self.auth.invalidate(expired)
                raise expired from error
        if not self.config.token:
            await self._persist_response_cookies(response, sent_cookies)
            self._ensure_keepalive()
        return result, len(content)

    async def _request_uncached(
        self,
        method: str,
        path: str,
        url: str,
        cookies: list[Cookie],
        body: Any,
        form_body: bool,
        deadline: float | None,
        *,
        extra_headers: dict[str, str] | None = None,
        allow_auth_retry: bool = True,
        auto_refresh: bool = False,
    ) -> Any:
        result, _ = await self._request_uncached_with_size(
            method,
            path,
            url,
            cookies,
            body,
            form_body,
            deadline,
            extra_headers=extra_headers,
            allow_auth_retry=allow_auth_retry,
            auto_refresh=auto_refresh,
        )
        return result

    async def _read_capped(self, response: httpx.Response, *, inspect_only: bool = False) -> bytes:
        content = bytearray()
        limit = 1024 if inspect_only else MAX_BYTES
        async for chunk in response.aiter_bytes():
            if len(content) + len(chunk) > limit:
                if inspect_only:
                    content.extend(chunk[: limit - len(content)])
                    break
                raise _ResponseTooLarge
            content.extend(chunk)
        return bytes(content)

    async def datasources(self, *, org_id: str | int | None = None) -> list[dict[str, Any]]:
        normalized_org = normalize_org_id(org_id)
        if normalized_org is None and self._datasources and self._datasources[0] > time.monotonic():
            return copy.deepcopy(self._datasources[1])
        cache_generation = self._cache_generation
        req_kwargs: dict[str, Any] = (
            {"org_id": normalized_org} if normalized_org is not None else {}
        )
        try:
            result = await self.request("GET", "/api/datasources", **req_kwargs)
        except ToolError as error:
            if error.error_code != "FORBIDDEN":
                raise
            settings = await self.request("GET", "/api/frontend/settings", **req_kwargs)
            ds_map = settings.get("datasources") if isinstance(settings, dict) else None
            if not isinstance(ds_map, dict):
                raise error
            result = [
                item
                for item in ds_map.values()
                if isinstance(item, dict)
                and isinstance(item.get("uid"), str)
                and not str(item.get("name", "")).startswith("-- ")
            ]
        if not isinstance(result, list):
            raise ToolError("UPSTREAM_ERROR", "Invalid datasource response.", "Try again.")
        values = [item for item in result if isinstance(item, dict)]
        if normalized_org is None:
            # request() already returns an isolated copy; store it directly and copy once on return.
            if self._cache_generation == cache_generation:
                self._datasources = (time.monotonic() + 60, values)
            return copy.deepcopy(values)
        return values

    async def datasource(
        self,
        uid: str | None,
        name: str | None,
        expected_type: str | tuple[str, ...] | None = None,
        *,
        org_id: str | int | None = None,
    ) -> dict[str, Any]:
        if uid and name:
            raise ToolError(
                "INVALID_INPUT",
                "Specify at most one datasource UID or name.",
                "Provide either datasource_uid or datasource_name, not both.",
            )
        items = await self.datasources(org_id=org_id)
        types = (
            None
            if expected_type is None
            else ((expected_type,) if isinstance(expected_type, str) else expected_type)
        )
        if not uid and not name:
            candidates = (
                [item for item in items if item.get("type") in types]
                if types is not None
                else list(items)
            )
            defaults = [item for item in candidates if item.get("isDefault") is True]
            if len(defaults) == 1:
                return defaults[0]
            if len(candidates) == 1:
                return candidates[0]
            if not candidates:
                type_label = f" matching {', '.join(types)}" if types else ""
                raise ToolError(
                    "DATASOURCE_NOT_FOUND",
                    f"No datasource{type_label} was found.",
                    "List datasources with grafana_list_datasources.",
                )
            raise ToolError(
                "INVALID_INPUT",
                "Multiple datasources match; specify datasource_uid or datasource_name.",
                "Call grafana_list_datasources and pass datasource_uid.",
            )
        matched: dict[str, Any] | None = None
        if uid:
            matched = next((item for item in items if item.get("uid") == uid), None)
        elif name:
            lowered = name.lower()
            matched = next((item for item in items if item.get("name") == name), None) or next(
                (
                    item
                    for item in items
                    if isinstance(item.get("name"), str) and item["name"].lower() == lowered
                ),
                None,
            )
            if matched is None:
                substring_all = [
                    item
                    for item in items
                    if isinstance(item.get("name"), str) and lowered in item["name"].lower()
                ]
                substring_typed = (
                    [item for item in substring_all if item.get("type") in types]
                    if types is not None
                    else substring_all
                )
                candidates = substring_typed or substring_all
                if len(candidates) == 1:
                    matched = candidates[0]
                elif len(candidates) > 1:
                    choices = ", ".join(
                        f"{item.get('name')} ({item.get('uid')})" for item in candidates[:10]
                    )
                    raise ToolError(
                        "INVALID_INPUT",
                        f"Multiple datasources match '{name}': {choices}.",
                        "Provide an exact datasource_name or datasource_uid.",
                    )
        if matched is not None:
            if types is not None and matched.get("type") not in types:
                raise ToolError(
                    "DATASOURCE_NOT_FOUND",
                    f"Datasource is not one of: {', '.join(types)}.",
                    "Choose a matching datasource.",
                )
            return matched
        raise ToolError(
            "DATASOURCE_NOT_FOUND",
            "Datasource was not found.",
            "List datasources and choose its UID.",
        )

    async def datasource_request(
        self,
        datasource_uid: str,
        endpoint: str,
        query: dict[str, Any],
        *,
        method: str = "GET",
        json_body: bool = False,
        headers: dict[str, str] | None = None,
        org_id: str | int | None = None,
        deadline: float | None = None,
    ) -> Any:
        """Use modern resources route, then safe legacy proxy fallback only when unsupported."""
        deadline = (
            deadline if deadline is not None else time.monotonic() + self.config.timeout_seconds
        )
        token = _request_deadline.set(deadline)
        try:
            resources_path = f"/api/datasources/uid/{datasource_uid}/resources{endpoint}"
            proxy_path = f"/api/datasources/proxy/uid/{datasource_uid}{endpoint}"
            cached_mode = self._datasource_route_mode.get(datasource_uid)
            first_path, second_path, first_mode, second_mode = (
                (proxy_path, resources_path, "proxy", "resources")
                if cached_mode == "proxy"
                else (resources_path, proxy_path, "resources", "proxy")
            )
            request_kwargs: dict[str, Any] = {
                "query": query if method == "GET" else None,
                "body": query if method == "POST" else None,
                "form_body": method == "POST" and not json_body,
            }
            if headers:
                request_kwargs["headers"] = headers
            if org_id is not None:
                request_kwargs["org_id"] = org_id
            try:
                result = await self.request(method, first_path, **request_kwargs)
                self._datasource_route_mode[datasource_uid] = first_mode
                return result
            except ToolError as error:
                if error.error_code != "NOT_FOUND":
                    raise
                LOG.info(
                    "Datasource route fallback datasource_uid=%s from=%s to=%s",
                    datasource_uid,
                    first_mode,
                    second_mode,
                )
            result = await self.request(method, second_path, **request_kwargs)
            self._datasource_route_mode[datasource_uid] = second_mode
            return result
        finally:
            _request_deadline.reset(token)

    async def query_ds(
        self,
        queries: list[dict[str, Any]],
        from_ms: str | int,
        to_ms: str | int,
        *,
        org_id: str | int | None = None,
        deadline: float | None = None,
    ) -> Any:
        """Execute read-only datasource queries through Grafana's unified /api/ds/query endpoint."""
        req_kwargs: dict[str, Any] = {
            "body": {"queries": queries, "from": str(from_ms), "to": str(to_ms)},
            "form_body": False,
            "deadline": deadline,
        }
        if org_id is not None:
            req_kwargs["org_id"] = org_id
        return await self.request("POST", "/api/ds/query", **req_kwargs)
