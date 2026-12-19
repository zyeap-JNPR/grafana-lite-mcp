from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from .auth import AuthManager
from .config import Config
from .cookies import Cookie
from .models import ToolError
from .security import redact_url, safe_output_path, same_origin, ui_path
from .security import uid as validate_uid

_CHROMIUM_REV_RE = re.compile(r"^(chromium(?:_headless_shell)?)-(\d+)$")
_LOADING_SELECTOR = '.panel-loading, [data-testid="Spinner"], [aria-label="Loading"]'


def is_missing_browser_error(error: BaseException) -> bool:
    message = str(error).lower()
    return "executable doesn't exist" in message or "playwright install" in message


def find_fallback_chromium_executable(error: BaseException) -> str | None:
    marker = "Executable doesn't exist at "
    text = str(error)
    idx = text.find(marker)
    if idx < 0:
        return None
    raw_path = text[idx + len(marker) :].splitlines()[0].strip()
    if not raw_path:
        return None
    missing = Path(raw_path)
    for parent in missing.parents:
        matched = _CHROMIUM_REV_RE.match(parent.name)
        if matched is None:
            continue
        prefix = matched.group(1)
        rel_subpath = missing.relative_to(parent)
        cache_root = parent.parent
        if not cache_root.is_dir():
            return None
        candidates: list[tuple[int, Path]] = []
        for entry in cache_root.iterdir():
            entry_match = _CHROMIUM_REV_RE.match(entry.name)
            if entry_match is None or entry_match.group(1) != prefix:
                continue
            candidate_bin = entry / rel_subpath
            if candidate_bin.is_file():
                candidates.append((int(entry_match.group(2)), candidate_bin))
        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            return str(candidates[0][1])
        return None
    return None


def install_chromium() -> bool:
    print("Installing Playwright Chromium...", file=sys.stderr)
    try:
        result = subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            check=False,
            env={**os.environ, "NODE_USE_SYSTEM_CA": "1"},
            stdout=sys.stderr,
            stderr=sys.stderr,
        )
    except OSError:
        return False
    return result.returncode == 0


async def launch_chromium(pw: Any, *, headless: bool) -> Any:
    try:
        return await pw.chromium.launch(headless=headless)
    except Exception as error:
        if not is_missing_browser_error(error):
            raise
        fallback_exe = find_fallback_chromium_executable(error)
        if fallback_exe is not None:
            return await pw.chromium.launch(headless=headless, executable_path=fallback_exe)
        if not install_chromium():
            raise
        return await pw.chromium.launch(headless=headless)


async def launch_persistent_chromium(pw: Any, profile_dir: Path, *, headless: bool) -> Any:
    try:
        return await pw.chromium.launch_persistent_context(str(profile_dir), headless=headless)
    except Exception as error:
        if not is_missing_browser_error(error):
            raise
        fallback_exe = find_fallback_chromium_executable(error)
        if fallback_exe is not None:
            return await pw.chromium.launch_persistent_context(
                str(profile_dir), headless=headless, executable_path=fallback_exe
            )
        if not install_chromium():
            raise
        return await pw.chromium.launch_persistent_context(str(profile_dir), headless=headless)


def _browser_auth_headers(config: Config, *, org_id: str | None = None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if config.token:
        headers["Authorization"] = f"Bearer {config.token}"
    effective_org = (
        org_id
        if org_id is not None
        else (str(config.org_id) if config.org_id is not None else None)
    )
    if effective_org is not None:
        headers["X-Grafana-Org-Id"] = effective_org
    return headers


async def _same_origin_only(
    route: Any,
    request: Any,
    grafana_url: str,
    auth_headers: dict[str, str] | None = None,
) -> None:
    if not same_origin(request.url, grafana_url):
        await route.abort()
    elif auth_headers:
        req_headers = getattr(request, "headers", None)
        merged = {**(req_headers if isinstance(req_headers, dict) else {}), **auth_headers}
        await route.continue_(headers=merged)
    else:
        await route.continue_()


def _browser_storage_state(config: Config, cookies: list[Cookie]) -> dict[str, Any]:
    if not config.token and config.state_path.exists():
        return {"storage_state": str(config.state_path)}
    return {
        "storage_state": {
            "cookies": [
                {
                    "name": cookie.name,
                    "value": cookie.value,
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "secure": cookie.secure,
                    "expires": cookie.expires,
                }
                for cookie in cookies
            ],
            "origins": [],
        }
    }


def _same_origin_links(hrefs: Iterable[str | None], base_url: str, limit: int) -> list[str]:
    links: list[str] = []
    seen: set[str] = set()
    for href in hrefs:
        if href is None:
            continue
        absolute_url = urljoin(base_url, href)
        if not same_origin(absolute_url, base_url):
            continue
        sanitized_url = redact_url(absolute_url)
        if sanitized_url in seen:
            continue
        seen.add(sanitized_url)
        links.append(sanitized_url)
        if len(links) == limit:
            break
    return links


async def _require_authenticated(
    context: Any, config: Config, auth_headers: dict[str, str] | None = None
) -> None:
    kwargs: dict[str, Any] = {
        "max_redirects": 0,
        "timeout": int(config.timeout_seconds * 1000),
    }
    if auth_headers:
        kwargs["headers"] = auth_headers
    response = await context.request.get(urljoin(config.url, "api/user"), **kwargs)
    if response.status != 200 or "application/json" not in response.headers.get("content-type", ""):
        hint = (
            "Verify GRAFANA_TOKEN permissions."
            if config.token
            else "Run: grafana-lite-mcp auth refresh"
        )
        raise ToolError("AUTH_EXPIRED", "Grafana session expired or missing.", hint)


def _valid_variable_value(value: Any) -> bool:
    if isinstance(value, str):
        return len(value) <= 2048
    if isinstance(value, list) and 0 < len(value) <= 50:
        return all(isinstance(item, str) and len(item) <= 2048 for item in value)
    return False


def _validate_org_id(org_id: int | str | None) -> str | None:
    if org_id is None:
        return None
    if isinstance(org_id, bool):
        raise ToolError("INVALID_INPUT", "Invalid org ID.", "Use a positive integer org ID.")
    if isinstance(org_id, int):
        if org_id < 1:
            raise ToolError("INVALID_INPUT", "Invalid org ID.", "Use a positive integer org ID.")
        return str(org_id)
    if isinstance(org_id, str) and org_id.isascii() and org_id.isdigit() and int(org_id) > 0:
        return str(int(org_id))
    raise ToolError("INVALID_INPUT", "Invalid org ID.", "Use a positive integer org ID.")


def _validate_dimensions(width: int | None, height: int | None) -> None:
    if width is not None and (
        not isinstance(width, int) or isinstance(width, bool) or not 320 <= width <= 3840
    ):
        raise ToolError(
            "INVALID_INPUT", "Invalid screenshot width.", "Use a width from 320 through 3840."
        )
    if height is not None and (
        not isinstance(height, int) or isinstance(height, bool) or not 200 <= height <= 2160
    ):
        raise ToolError(
            "INVALID_INPUT", "Invalid screenshot height.", "Use a height from 200 through 2160."
        )


def _validate_dashboard_params(
    panel_id: int | None,
    variables: dict[str, Any] | None,
    theme: str | None,
    org_id: int | str | None,
) -> str | None:
    if panel_id is not None and (
        not isinstance(panel_id, int) or isinstance(panel_id, bool) or panel_id < 1
    ):
        raise ToolError("INVALID_INPUT", "Invalid panel ID.", "Use a positive integer panel ID.")
    if theme not in {None, "light", "dark"}:
        raise ToolError("INVALID_INPUT", "Invalid theme.", "Use light or dark.")
    if variables is not None and (
        not isinstance(variables, dict)
        or len(variables) > 50
        or any(
            not isinstance(name, str)
            or not name
            or len(name) > 128
            or not _valid_variable_value(value)
            for name, value in variables.items()
        )
    ):
        raise ToolError(
            "INVALID_INPUT",
            "Invalid dashboard variables.",
            "Use up to 50 non-empty variable names and string or string-list values.",
        )
    return _validate_org_id(org_id)


def _screenshot_url(
    config: Config,
    dashboard_uid: str,
    panel_id: int | None,
    from_time: str | None,
    to_time: str | None,
    variables: dict[str, Any] | None,
    theme: str | None,
    org_id: int | str | None = None,
) -> str:
    validated_org_id = _validate_dashboard_params(panel_id, variables, theme, org_id)
    params: dict[str, str | int | list[str]] = {
        **({"viewPanel": panel_id} if panel_id is not None else {}),
        **({"from": from_time} if from_time is not None else {}),
        **({"to": to_time} if to_time is not None else {}),
        **{f"var-{name}": value for name, value in (variables or {}).items()},
        **({"theme": theme} if theme is not None else {}),
        **({"orgId": validated_org_id} if validated_org_id is not None else {}),
    }
    base = urljoin(config.url, f"d/{dashboard_uid}")
    return f"{base}?{urlencode(params, doseq=True)}" if params else base


def render_url(
    config: Config,
    dashboard_uid: str,
    panel_id: int | None,
    from_time: str | None,
    to_time: str | None,
    variables: dict[str, Any] | None,
    width: int | None,
    height: int | None,
    theme: str | None,
    org_id: int | str | None = None,
) -> tuple[str, dict[str, str | list[str]]]:
    """Build the Grafana Image Renderer path and query parameters."""
    safe_uid = validate_uid(dashboard_uid, "dashboard_uid")
    _validate_dimensions(width, height)
    validated_org_id = _validate_dashboard_params(panel_id, variables, theme, org_id)
    path = f"/render/d-solo/{safe_uid}" if panel_id is not None else f"/render/d/{safe_uid}"
    params: dict[str, str | list[str]] = {
        "width": str(width or 1440),
        "height": str(height or 900),
    }
    if panel_id is not None:
        params["panelId"] = str(panel_id)
    if from_time is not None:
        params["from"] = from_time
    if to_time is not None:
        params["to"] = to_time
    if theme is not None:
        params["theme"] = theme
    if validated_org_id is not None:
        params["orgId"] = validated_org_id
    for name, value in (variables or {}).items():
        params[f"var-{name}"] = value
    return path, params


async def _wait_for_stable_dashboard(page: Any, timeout_ms: int) -> None:
    async with asyncio.timeout(timeout_ms / 1000):
        await page.wait_for_function("document.readyState === 'complete'", timeout=timeout_ms)
        await page.wait_for_function(
            "() => !document.fonts || document.fonts.status === 'loaded'", timeout=timeout_ms
        )
        spinner_timeout = min(timeout_ms, 4000)
        try:
            await page.wait_for_function(
                "(sel) => document.querySelectorAll(sel).length === 0",
                arg=_LOADING_SELECTOR,
                timeout=spinner_timeout,
            )
        except Exception:
            pass
        await page.wait_for_timeout(min(250, timeout_ms))


async def screenshot(
    config: Config,
    dashboard_uid: str,
    panel_id: int | None,
    from_time: str | None,
    to_time: str | None,
    variables: dict[str, Any] | None,
    width: int | None,
    height: int | None,
    theme: str | None,
    output_name: str | None,
    org_id: int | str | None = None,
) -> dict[str, str]:
    _validate_dimensions(width, height)
    validated_org_id = _validate_org_id(org_id)
    target = safe_output_path(config.screenshot_dir, output_name)
    url = _screenshot_url(
        config, dashboard_uid, panel_id, from_time, to_time, variables, theme, validated_org_id
    )
    timeout_ms = int(config.timeout_seconds * 1000)
    cookies = [] if config.token else AuthManager(config).cookies()
    auth_headers = _browser_auth_headers(config, org_id=validated_org_id)
    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        browser = await launch_chromium(pw, headless=True)
        try:
            context = await browser.new_context(
                **_browser_storage_state(config, cookies),
                viewport={"width": width or 1440, "height": height or 900},
            )
            await _require_authenticated(context, config, auth_headers or None)
            page = await context.new_page()
            await page.route(
                "**/*",
                lambda route, request: _same_origin_only(
                    route, request, config.url, auth_headers or None
                ),
            )
            await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if urlsplit(page.url).hostname != config.host:
                raise ToolError(
                    "AUTH_EXPIRED",
                    "Grafana session expired or missing.",
                    "Run: grafana-lite-mcp auth refresh",
                )
            await _wait_for_stable_dashboard(page, timeout_ms)
            if target.is_symlink():
                raise ToolError(
                    "INVALID_INPUT",
                    "Screenshot target cannot be a symlink.",
                    "Choose another output name.",
                )
            await page.screenshot(path=str(target))
            os.chmod(target, 0o600)
            await context.close()
        except ToolError:
            raise
        except Exception as error:
            raise ToolError(
                "BROWSER_ERROR", "Browser screenshot failed.", "Install Chromium and retry."
            ) from error
        finally:
            await browser.close()
    return {"path": str(target)}


async def page_info(
    config: Config, path: str, include_text: bool, max_links: int
) -> dict[str, object]:
    url = urljoin(config.url, ui_path(path).lstrip("/"))
    cookies = [] if config.token else AuthManager(config).cookies()
    auth_headers = _browser_auth_headers(config)
    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        browser = await launch_chromium(pw, headless=True)
        try:
            context = await browser.new_context(**_browser_storage_state(config, cookies))
            await _require_authenticated(context, config, auth_headers or None)
            page = await context.new_page()
            await page.route(
                "**/*",
                lambda route, request: _same_origin_only(
                    route, request, config.url, auth_headers or None
                ),
            )
            await page.goto(
                url, wait_until="domcontentloaded", timeout=int(config.timeout_seconds * 1000)
            )
            if urlsplit(page.url).hostname != config.host:
                raise ToolError(
                    "AUTH_EXPIRED",
                    "Grafana session expired or missing.",
                    "Run: grafana-lite-mcp auth refresh",
                )
            raw_hrefs: object = await page.locator("a").evaluate_all(
                "(anchors) => anchors.map((anchor) => anchor.getAttribute('href'))"
            )
            hrefs = (
                [href for href in raw_hrefs if isinstance(href, str)]
                if isinstance(raw_hrefs, list)
                else []
            )
            result: dict[str, object] = {
                "title": await page.title(),
                "path": urlsplit(page.url).path,
                "links": _same_origin_links(hrefs, page.url, max_links),
            }
            if include_text:
                result["text"] = (await page.locator("body").inner_text())[:20_000]
            await context.close()
            return result
        except ToolError:
            raise
        except Exception as error:
            raise ToolError(
                "BROWSER_ERROR", "Browser page inspection failed.", "Install Chromium and retry."
            ) from error
        finally:
            await browser.close()
