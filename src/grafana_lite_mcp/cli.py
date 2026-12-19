from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import shutil
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from .auth import AuthManager
from .browser import (
    is_missing_browser_error,
    launch_chromium,
    launch_persistent_chromium,
)
from .config import Config, load_config, validate_url
from .cookies import extract_cookies
from .models import ToolError
from .security import same_origin
from .storage_state import read_state, state_lock, write_state

_INSTANCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_IDP_COMPANIONS: dict[str, tuple[str, ...]] = {
    "okta.com": ("okta.com", "oktacdn.com", "duosecurity.com"),
    "duosecurity.com": ("duosecurity.com",),
    "microsoftonline.com": ("microsoftonline.com", "msauth.net", "msftauth.net", "live.com"),
    "onelogin.com": ("onelogin.com",),
    "auth0.com": ("auth0.com",),
    "pingidentity.com": ("pingidentity.com",),
    "google.com": ("accounts.google.com", "gstatic.com"),
}


def _configure_logging(log_level: str) -> None:
    level = logging.getLevelName(log_level.upper())
    logging.basicConfig(level=level if isinstance(level, int) else logging.INFO, stream=sys.stderr)


def _idp_hosts(values: list[str]) -> set[str]:
    hosts: set[str] = set()
    for value in values:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if (
            parsed.hostname is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.scheme not in {"", "https"}
            or port not in {None, 443}
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ToolError(
                "INVALID_INPUT",
                "IdP allowlist entries must be HTTPS hostnames or origins on port 443.",
                "Use --idp-host your-company.okta.com.",
            )
        hosts.add(parsed.hostname.lower())
    return hosts


def _allowed_login_host(url: str, grafana_url: str, idp_hosts: set[str]) -> bool:
    if same_origin(url, grafana_url):
        return True
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return (
        parsed.scheme.lower() == "https"
        and port in {None, 443}
        and parsed.username is None
        and parsed.password is None
        and any(host == allowed or host.endswith(f".{allowed}") for allowed in idp_hosts)
    )


def _grafana_user_url(config: Config) -> str:
    return urljoin(config.url, "api/user")


def _expand_idp_host(host: str) -> set[str]:
    lowered = host.lower().strip(".")
    expanded = {lowered}
    for suffix, companions in _IDP_COMPANIONS.items():
        if lowered == suffix or lowered.endswith(f".{suffix}"):
            expanded.update(companions)
    return expanded


async def _discover_idp_hosts(grafana_url: str, timeout: float = 5.0) -> set[str]:
    discovered: set[str] = set()
    grafana_host = (urlsplit(grafana_url).hostname or "").lower()
    base = grafana_url.rstrip("/") + "/"
    login_paths = (
        "login",
        "login/okta",
        "login/generic_oauth",
        "login/azuread",
        "login/saml",
        "login/google",
    )

    async def _probe(client: httpx.AsyncClient, login_path: str) -> set[str]:
        found: set[str] = set()
        current = urljoin(base, login_path)
        for _ in range(5):
            response = await client.get(current)
            location = response.headers.get("location")
            if not location:
                break
            next_url = urljoin(current, location)
            parsed = urlsplit(next_url)
            host = (parsed.hostname or "").lower()
            try:
                port = parsed.port
            except ValueError:
                break
            if (
                parsed.scheme.lower() == "https"
                and port in {None, 443}
                and parsed.username is None
                and parsed.password is None
                and host
                and host != grafana_host
            ):
                found.update(_expand_idp_host(host))
            if response.status_code not in {301, 302, 303, 307, 308}:
                break
            current = next_url
        return found

    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=timeout) as client:
            results = await asyncio.gather(
                *(_probe(client, login_path) for login_path in login_paths),
                return_exceptions=True,
            )
        for item in results:
            if isinstance(item, set):
                discovered.update(item)
    except Exception:
        return discovered
    return discovered


def _login_idp_hosts(values: list[str], state_dir: Path | None = None) -> set[str]:
    raw_env = os.environ.get("GRAFANA_IDP_HOSTS", "").strip()
    if not raw_env and state_dir is not None:
        state_env = state_dir / ".env"
        if state_env.is_file():
            from dotenv import dotenv_values

            raw_env = (dotenv_values(state_env).get("GRAFANA_IDP_HOSTS") or "").strip()
    env_hosts = [value.strip() for value in raw_env.split(",") if value.strip()]
    return _idp_hosts([*env_hosts, *values])


def _is_profile_locked_error(error: BaseException) -> bool:
    message = str(error).lower()
    return (
        "singletonlock" in message
        or "processsingleton" in message
        or "profile appears to be in use" in message
        or "already running" in message
    )


def _format_auth_error(error: BaseException) -> str:
    if is_missing_browser_error(error):
        return (
            "Authentication setup failed: Playwright Chromium is not installed. "
            "Run: uvx --from playwright playwright install chromium"
        )
    if "closed" in str(error).lower():
        return "Authentication setup failed: Browser window was closed before sign-in completed."
    return f"Authentication setup failed: {type(error).__name__}"


HEADLESS_REFRESH_TIMEOUT_SECONDS = 10.0


async def _auth_login(
    refresh: bool,
    idp_hosts: list[str],
    *,
    persistent_profile: bool = False,
    headless_first: bool = False,
) -> int:
    try:
        config = load_config()
        if config.browser_profile_dir is None:
            candidate_profile = (
                Path("~/.config/grafana-lite-mcp/browser-profile").expanduser()
                if persistent_profile
                else config.state_path.parent / "browser-profile"
            )
            if persistent_profile or candidate_profile.is_dir():
                config = Config(
                    url=config.url,
                    state_path=config.state_path,
                    session=config.session,
                    session_cookie_name=config.session_cookie_name,
                    extra_cookies=config.extra_cookies,
                    org_id=config.org_id,
                    screenshot_dir=config.screenshot_dir,
                    max_lookback_days=config.max_lookback_days,
                    timeout_seconds=config.timeout_seconds,
                    log_level=config.log_level,
                    token=config.token,
                    browser_profile_dir=candidate_profile,
                    keepalive_interval_seconds=config.keepalive_interval_seconds,
                    auto_refresh=config.auto_refresh,
                )
        allowed_idp_hosts = _login_idp_hosts(idp_hosts, config.state_path.parent)
        if not allowed_idp_hosts:
            allowed_idp_hosts = await _discover_idp_hosts(config.url)
        with state_lock(config.state_path, "login"):
            return await _auth_login_locked(
                config, refresh, allowed_idp_hosts, headless_first=headless_first
            )
    except ToolError as error:
        print(f"{error.message} {error.hint}", file=sys.stderr)
        return 1
    except Exception as error:
        print(_format_auth_error(error), file=sys.stderr)
        return 1


async def _run_browser_login(
    config: Config,
    initial_state: Any,
    allowed_idp_hosts: set[str],
    *,
    headless: bool,
    timeout_seconds: float,
) -> bool:
    from playwright.async_api import async_playwright

    from .client import GrafanaClient

    async with async_playwright() as pw:
        browser: Any = None
        context: Any = None
        if config.browser_profile_dir is not None:
            profile_dir = config.browser_profile_dir.expanduser()
            profile_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(profile_dir, 0o700)
            try:
                context = await launch_persistent_chromium(pw, profile_dir, headless=headless)
            except Exception as error:
                if _is_profile_locked_error(error):
                    print(
                        "Persistent browser profile is busy; using temporary context.",
                        file=sys.stderr,
                    )
                    browser = await launch_chromium(pw, headless=headless)
                    context = await browser.new_context(storage_state=initial_state)
                else:
                    raise
            if browser is None and initial_state and initial_state.get("cookies"):
                now = time.time()
                valid_cookies = [
                    cookie
                    for cookie in initial_state["cookies"]
                    if cookie.get("expires", 0) <= 0 or cookie["expires"] > now
                ]
                if valid_cookies:
                    await context.add_cookies(valid_cookies)
        else:
            browser = await launch_chromium(pw, headless=headless)
            context = await browser.new_context(storage_state=initial_state)
        try:
            effective_idp_hosts: set[str] = set()
            for host in allowed_idp_hosts:
                effective_idp_hosts.update(_expand_idp_host(host))
            allow_okta_loopback = "okta.com" in effective_idp_hosts
            page = (
                context.pages[0]
                if isinstance(getattr(context, "pages", None), list) and context.pages
                else await context.new_page()
            )
            await page.route(
                "**/*",
                lambda route, request: (
                    route.continue_()
                    if (
                        urlsplit(request.url).scheme.lower() in {"data", "blob", "about"}
                        or _allowed_login_host(request.url, config.url, effective_idp_hosts)
                        or (
                            allow_okta_loopback
                            and (urlsplit(request.url).hostname or "") in {"127.0.0.1", "localhost"}
                        )
                    )
                    else route.abort()
                ),
            )
            try:
                await page.goto(config.url)
            except Exception as error:
                if "ERR_ABORTED" not in str(error) and "interrupted" not in str(error).lower():
                    raise
            if (
                isinstance(getattr(page, "url", None), str)
                and urlsplit(page.url).path.rstrip("/").endswith("/login")
                and "okta.com" in effective_idp_hosts
            ):
                try:
                    await page.goto(urljoin(config.url, "login/okta"))
                except Exception as error:
                    if "ERR_ABORTED" not in str(error) and "interrupted" not in str(error).lower():
                        raise
            sign_in_deadline = time.monotonic() + timeout_seconds
            poll_interval_ms = 250.0
            while time.monotonic() < sign_in_deadline:
                try:
                    response = await context.request.get(
                        _grafana_user_url(config),
                        max_redirects=0,
                        timeout=min(
                            config.timeout_seconds,
                            max(0.001, sign_in_deadline - time.monotonic()),
                        )
                        * 1000,
                    )
                    if response.status == 200 and "application/json" in response.headers.get(
                        "content-type", ""
                    ):
                        user = await response.json()
                        if isinstance(user, dict) and isinstance(user.get("id"), int):
                            break
                except Exception as poll_error:
                    if "closed" in str(poll_error).lower():
                        raise
                await page.wait_for_timeout(
                    min(poll_interval_ms, max(0, sign_in_deadline - time.monotonic()) * 1000)
                )
                poll_interval_ms = min(2000.0, poll_interval_ms * 2.0)
            else:
                return False
            state = await context.storage_state()
            scoped = extract_cookies({"cookies": state["cookies"]}, config.url)
            if not scoped or any(
                item.expires > 0 and item.expires <= time.time() for item in scoped
            ):
                raise ToolError(
                    "AUTH_EXPIRED",
                    "Browser sign-in did not provide a valid Grafana cookie.",
                    "Complete browser sign-in and retry.",
                )
            with state_lock(config.state_path, "write"):
                write_state(
                    config.state_path,
                    {
                        "cookies": [
                            {
                                "name": item.name,
                                "value": item.value,
                                "domain": config.host,
                                "path": item.path,
                                "secure": item.secure,
                                "expires": item.expires,
                            }
                            for item in scoped
                        ]
                    },
                )
            from dataclasses import replace

            async with GrafanaClient(replace(config, auto_refresh=False)) as client:
                await client.request("GET", "/api/user")
            return True
        finally:
            if browser is not None:
                with suppress(Exception):
                    await browser.close()
            elif context is not None:
                with suppress(Exception):
                    await context.close()


async def _auth_login_locked(
    config: Config,
    refresh: bool,
    allowed_idp_hosts: set[str],
    *,
    headless_first: bool = False,
) -> int:
    try:
        from playwright.async_api import StorageState

        initial_state: StorageState | None = None
        if refresh and config.state_path.exists(follow_symlinks=False):
            try:
                scoped = extract_cookies(read_state(config.state_path), config.url)
            except ToolError as error:
                if error.error_code != "AUTH_INVALID_STATE":
                    raise
                scoped = []
            initial_state = {
                "cookies": [
                    {
                        "name": item.name,
                        "value": item.value,
                        "domain": config.host,
                        "path": item.path,
                        "secure": item.secure,
                        "expires": item.expires,
                        "httpOnly": True,
                        "sameSite": "Lax",
                    }
                    for item in scoped
                ],
                "origins": [],
            }
        completed = False
        if refresh and headless_first:
            completed = await _run_browser_login(
                config,
                initial_state,
                allowed_idp_hosts,
                headless=True,
                timeout_seconds=HEADLESS_REFRESH_TIMEOUT_SECONDS,
            )
        if not completed:
            completed = await _run_browser_login(
                config,
                initial_state,
                allowed_idp_hosts,
                headless=False,
                timeout_seconds=300.0,
            )
        if not completed:
            raise ToolError(
                "AUTH_EXPIRED",
                "Sign-in did not return to Grafana within five minutes.",
                "Complete browser sign-in and retry.",
            )
        print(f"Saved Grafana session state: {config.state_path}", file=sys.stderr)
        return 0
    except ToolError as error:
        print(f"{error.message} {error.hint}", file=sys.stderr)
        return 1
    except Exception as error:
        print(_format_auth_error(error), file=sys.stderr)
        return 1


def _auth_status(verify: bool) -> int:
    config = load_config()
    try:
        manager = AuthManager(config)
        status = manager.local_status()
        if verify and status.get("authenticated"):
            asyncio.run(_keepalive(config))
            status["session_verified"] = True
            status["cookie_expiry_only"] = False
        print(json.dumps(status, sort_keys=True))
        return 0 if status.get("authenticated") else 1
    except ToolError as error:
        print(error.error_code, file=sys.stderr)
        return 1


async def _keepalive(config: Config) -> None:
    from .client import GrafanaClient

    async with GrafanaClient(config) as client:
        user = await client.request("GET", "/api/user")
        if not isinstance(user, dict) or not isinstance(user.get("id"), int):
            raise ToolError(
                "UPSTREAM_ERROR",
                "Grafana returned an invalid user response.",
                "Check Grafana availability.",
            )


def _write_env_file(
    env_path: Path,
    *,
    grafana_url: str,
    idp_hosts: set[str],
    persistent_profile: bool,
    instance_name: str = "grafana-lite",
    token_auth: bool = False,
) -> dict[str, str]:
    env_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if env_path.parent.is_symlink() or env_path.is_symlink():
        raise ToolError(
            "AUTH_INSECURE_STATE",
            "Environment file or directory cannot be a symlink.",
            f"Use a regular file path for {env_path}.",
        )
    os.chmod(env_path.parent, 0o700)
    existing: dict[str, str] = {}
    if env_path.exists(follow_symlinks=False):
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            existing[key.strip()] = val.strip()
    existing["GRAFANA_URL"] = grafana_url
    if idp_hosts:
        existing["GRAFANA_IDP_HOSTS"] = ",".join(sorted(idp_hosts))
    if instance_name != "grafana-lite" and not token_auth:
        existing.setdefault(
            "GRAFANA_STORAGE_STATE_PATH",
            f"~/.config/grafana-lite-mcp/{instance_name}-storage-state.json",
        )
    if persistent_profile and not token_auth:
        default_profile = (
            "~/.config/grafana-lite-mcp/browser-profile"
            if instance_name == "grafana-lite"
            else f"~/.config/grafana-lite-mcp/browser-profile-{instance_name}"
        )
        existing.setdefault("GRAFANA_BROWSER_PROFILE_DIR", default_profile)
    if not token_auth:
        existing.setdefault("GRAFANA_KEEPALIVE_INTERVAL_SECONDS", "300")
        existing.setdefault("GRAFANA_AUTO_REFRESH", "1")
    lines = [f"{key}={val}" for key, val in existing.items()]
    content = "\n".join(lines) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(env_path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(env_path, 0o600)
    return existing


def _print_mcp_snippet(*, name: str, env_path: Path, explicit_env: bool) -> None:
    if explicit_env or name != "grafana-lite":
        display_env = str(env_path)
        home = str(Path.home())
        if display_env.startswith(home + os.sep):
            display_env = "~" + display_env[len(home) :]
        args = ["--env-file", display_env, "serve"]
    else:
        args = ["serve"]
    snippet = json.dumps(
        {"mcpServers": {name: {"command": "grafana-lite-mcp", "args": args}}},
        indent=2,
    )
    print(f"\nAdd to your MCP client configuration:\n{snippet}", file=sys.stderr)


def _auth_logout(*, purge_all: bool = False) -> int:
    from dotenv import find_dotenv, load_dotenv

    env_file = os.environ.get("GRAFANA_ENV_FILE")
    if env_file:
        load_dotenv(Path(env_file).expanduser())
    else:
        load_dotenv(find_dotenv(usecwd=True) or (Path.home() / ".config/grafana-lite-mcp/.env"))
    try:
        cfg = load_config()
        state_path = cfg.state_path
        profile_dir = cfg.browser_profile_dir
    except ToolError:
        state_path = Path(
            os.environ.get(
                "GRAFANA_STORAGE_STATE_PATH",
                "~/.config/grafana-lite-mcp/storage-state.json",
            )
        ).expanduser()
        raw_profile = os.environ.get("GRAFANA_BROWSER_PROFILE_DIR", "").strip()
        profile_dir = Path(raw_profile).expanduser() if raw_profile else None
    state_path.unlink(missing_ok=True)
    if purge_all:
        target_profile = (
            profile_dir or Path("~/.config/grafana-lite-mcp/browser-profile").expanduser()
        )
        if target_profile.is_symlink():
            target_profile.unlink(missing_ok=True)
        elif target_profile.exists():
            shutil.rmtree(target_profile, ignore_errors=True)
        print(
            "Removed local session state and persistent browser profile; "
            "server-side session remains active.",
            file=sys.stderr,
        )
        return 0
    print(
        "Removed local session state; server-side session remains active.",
        file=sys.stderr,
    )
    return 0


async def _run_init(
    *,
    url: str | None,
    idp_hosts: list[str],
    name: str = "grafana-lite",
    persistent_profile: bool = True,
    no_login: bool = False,
) -> int:
    from dotenv import find_dotenv, load_dotenv

    if not _INSTANCE_NAME_RE.fullmatch(name):
        raise ToolError(
            "INVALID_INPUT",
            "Invalid MCP server instance name.",
            "Use letters, numbers, hyphens, or underscores (for example grafana-prod).",
        )
    explicit_env_file = os.environ.get("GRAFANA_ENV_FILE")
    default_env = (
        "~/.config/grafana-lite-mcp/.env"
        if name == "grafana-lite"
        else f"~/.config/grafana-lite-mcp/{name}.env"
    )
    env_path = Path(explicit_env_file or default_env).expanduser()
    cwd_dotenv = (
        find_dotenv(usecwd=True) if not explicit_env_file and name == "grafana-lite" else ""
    )
    if explicit_env_file:
        load_dotenv(env_path)
    else:
        load_dotenv(cwd_dotenv or env_path)
        if cwd_dotenv and env_path.exists(follow_symlinks=False):
            load_dotenv(env_path)
    resolved_url = (url or os.environ.get("GRAFANA_URL") or "").strip()
    if not resolved_url and sys.stdin.isatty():
        resolved_url = input("Grafana URL (e.g. https://grafana.example.com): ").strip()
    resolved_url = validate_url(resolved_url)
    has_token = bool(
        (
            os.environ.get("GRAFANA_TOKEN") or os.environ.get("GRAFANA_SERVICE_ACCOUNT_TOKEN") or ""
        ).strip()
    )
    explicit_idp = _idp_hosts(idp_hosts)
    discovered_idp = set() if has_token else await _discover_idp_hosts(resolved_url)
    all_idp: set[str] = set()
    for host in explicit_idp | discovered_idp:
        all_idp.update(_expand_idp_host(host))
    written = _write_env_file(
        env_path,
        grafana_url=resolved_url,
        idp_hosts=all_idp,
        persistent_profile=persistent_profile,
        instance_name=name,
        token_auth=has_token,
    )
    if cwd_dotenv:
        cwd_env_path = Path(cwd_dotenv).resolve()
        if (
            cwd_env_path != env_path.resolve()
            and cwd_env_path.exists(follow_symlinks=False)
            and any(
                line.strip().startswith("GRAFANA_")
                for line in cwd_env_path.read_text(encoding="utf-8").splitlines()
            )
        ):
            _write_env_file(
                cwd_env_path,
                grafana_url=resolved_url,
                idp_hosts=all_idp,
                persistent_profile=persistent_profile,
                instance_name=name,
                token_auth=has_token,
            )
    os.environ["GRAFANA_ENV_FILE"] = str(env_path)
    load_config.cache_clear()
    print(f"Configured {env_path}", file=sys.stderr)
    if not no_login:
        if has_token:
            try:
                await _keepalive(load_config())
            except ToolError as error:
                print(f"{error.message} {error.hint}", file=sys.stderr)
                return 1
            print("Verified Grafana Service Account token.", file=sys.stderr)
            if not (written.get("GRAFANA_TOKEN") or written.get("GRAFANA_SERVICE_ACCOUNT_TOKEN")):
                print(
                    f"Note: token came from shell environment; add GRAFANA_TOKEN to {env_path} "
                    "or your MCP server env to persist.",
                    file=sys.stderr,
                )
        else:
            rc = await _auth_login(
                refresh=False,
                idp_hosts=list(all_idp),
                persistent_profile=persistent_profile,
            )
            if rc != 0:
                return rc
    _print_mcp_snippet(name=name, env_path=env_path, explicit_env=bool(explicit_env_file))
    return 0


def _parse_csv_flags(values: list[str] | None, env_var: str) -> list[str] | None:
    items: list[str] = []
    sources = values if values else ([os.environ[env_var]] if os.environ.get(env_var) else [])
    for entry in sources:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return items or None


def _schema_types(prop: dict[str, Any]) -> set[str]:
    types: set[str] = set()
    if isinstance(prop.get("type"), str):
        types.add(prop["type"])
    for branch in prop.get("anyOf", []):
        if isinstance(branch, dict) and isinstance(branch.get("type"), str):
            types.add(branch["type"])
    return types


def _coerce_arg_value(key: str, raw: str, schema: dict[str, Any]) -> Any:
    prop = schema.get("properties", {}).get(key)
    if not isinstance(prop, dict):
        return raw
    types = _schema_types(prop)
    if raw == "null" and "null" in types:
        return None
    if "boolean" in types and raw.lower() in {"true", "false", "1", "0"}:
        return raw.lower() in {"true", "1"}
    if "integer" in types and "string" not in types:
        try:
            return int(raw)
        except ValueError as error:
            raise ToolError(
                "INVALID_INPUT",
                f"Argument '{key}' must be an integer.",
                f"Pass a valid integer for --arg {key}=<int>.",
            ) from error
    if "number" in types and "string" not in types:
        try:
            return float(raw)
        except ValueError as error:
            raise ToolError(
                "INVALID_INPUT",
                f"Argument '{key}' must be a number.",
                f"Pass a valid number for --arg {key}=<number>.",
            ) from error
    if "object" in types or "array" in types:
        if raw.startswith(("{", "[")):
            try:
                return json.loads(raw)
            except json.JSONDecodeError as error:
                raise ToolError(
                    "INVALID_INPUT",
                    f"Argument '{key}' is not valid JSON.",
                    f"Pass valid JSON for --arg {key}=<json>.",
                ) from error
        if "array" in types:
            parts = [part.strip() for part in raw.split(",") if part.strip()]
            items_schema = prop.get("items")
            if not isinstance(items_schema, dict):
                for branch in prop.get("anyOf", []):
                    if (
                        isinstance(branch, dict)
                        and branch.get("type") == "array"
                        and isinstance(branch.get("items"), dict)
                    ):
                        items_schema = branch["items"]
                        break
            if isinstance(items_schema, dict) and items_schema.get("type") == "integer":
                try:
                    return [int(part) for part in parts]
                except ValueError as error:
                    raise ToolError(
                        "INVALID_INPUT",
                        f"Argument '{key}' items must be integers.",
                        f"Use comma-separated integers for --arg {key}=1,2.",
                    ) from error
            if isinstance(items_schema, dict) and items_schema.get("type") == "number":
                try:
                    return [float(part) for part in parts]
                except ValueError as error:
                    raise ToolError(
                        "INVALID_INPUT",
                        f"Argument '{key}' items must be numbers.",
                        f"Use comma-separated numbers for --arg {key}=0.5,0.95.",
                    ) from error
            return parts
    return raw


def _parse_var_pairs(pairs: list[str]) -> dict[str, str | list[str]] | None:
    if not pairs:
        return None
    variables: dict[str, str | list[str]] = {}
    for pair in pairs:
        if "=" not in pair:
            raise ToolError(
                "INVALID_INPUT",
                f"Invalid variable '{pair}'.",
                "Use --var name=value.",
            )
        key, val = pair.split("=", 1)
        key = key.strip()
        if not key:
            raise ToolError(
                "INVALID_INPUT", "Variable name cannot be empty.", "Use --var name=val."
            )
        existing = variables.get(key)
        if existing is None:
            variables[key] = val
        elif isinstance(existing, list):
            existing.append(val)
        else:
            variables[key] = [existing, val]
    return variables


def _print_json(data: Any, *, pretty: bool) -> None:
    print(json.dumps(data, indent=2 if pretty else None, sort_keys=True))


def _list_tools_cli(
    *,
    category: str | None,
    enabled_tools: list[str] | None,
    disabled_tools: list[str] | None,
    include_schema: bool,
    pretty: bool,
) -> int:
    from .server import TOOL_CATEGORIES, create_server

    effective_enabled = [category] if category else enabled_tools
    mcp = create_server(enabled_tools=effective_enabled, disabled_tools=disabled_tools)
    tool_to_cat = {
        tool_name: cat_name for cat_name, names in TOOL_CATEGORIES.items() for tool_name in names
    }
    rows: list[dict[str, Any]] = []
    for name, tool in sorted(mcp._tool_manager._tools.items()):
        entry: dict[str, Any] = {
            "name": name,
            "category": tool_to_cat.get(name, "other"),
            "description": (tool.description or "").strip(),
        }
        if include_schema:
            entry["parameters"] = tool.parameters
        rows.append(entry)
    _print_json({"tools": rows, "count": len(rows)}, pretty=pretty)
    return 0


def _is_error_result(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if "error_code" in result:
        return True
    nested_error = result.get("error")
    if isinstance(nested_error, dict) and "error_code" in nested_error:
        return True
    for list_key in ("results", "targets", "panels"):
        items = result.get(list_key)
        if isinstance(items, list) and items and all(_is_error_result(item) for item in items):
            return True
    return False


async def _invoke_tool_cli(
    tool_name: str,
    *,
    raw_json_args: str | None = None,
    kv_args: list[str] | None = None,
    explicit_params: dict[str, Any] | None = None,
    pretty: bool = False,
) -> int:
    import inspect

    from .client import GrafanaClient
    from .server import create_server

    params: dict[str, Any] = {}
    if raw_json_args:
        try:
            loaded = json.loads(raw_json_args)
        except json.JSONDecodeError as error:
            raise ToolError(
                "INVALID_INPUT",
                "Invalid JSON passed to --args.",
                'Pass a JSON object, e.g. --args \'{"query":"up"}\'.',
            ) from error
        if not isinstance(loaded, dict):
            raise ToolError(
                "INVALID_INPUT",
                "--args must decode to a JSON object.",
                'Pass a JSON object, e.g. --args \'{"query":"up"}\'.',
            )
        params.update(loaded)
    if explicit_params:
        params.update({k: v for k, v in explicit_params.items() if v is not None})

    config = load_config()
    async with GrafanaClient(config) as client:
        mcp = create_server(client=client)
        tool = mcp._tool_manager.get_tool(tool_name)
        if tool is None:
            available = ", ".join(sorted(mcp._tool_manager._tools))
            raise ToolError(
                "INVALID_INPUT",
                f"Unknown tool '{tool_name}'.",
                f"Run 'grafana-lite-mcp tools' to list valid tools ({available}).",
            )
        schema = tool.parameters if isinstance(tool.parameters, dict) else {}
        for pair in kv_args or []:
            if "=" not in pair:
                raise ToolError(
                    "INVALID_INPUT",
                    f"Invalid --arg '{pair}'.",
                    "Use --arg key=value.",
                )
            key, raw_val = pair.split("=", 1)
            key = key.strip()
            if not key:
                raise ToolError(
                    "INVALID_INPUT", "Argument key cannot be empty.", "Use --arg key=value."
                )
            params[key] = _coerce_arg_value(key, raw_val, schema)
        try:
            called = tool.run(params)
            result = await called if inspect.isawaitable(called) else called
        except Exception as error:
            if isinstance(error, ToolError):
                raise
            raise ToolError(
                "INVALID_INPUT",
                f"Invalid arguments for {tool_name}: {error}",
                f"Run 'grafana-lite-mcp tools --json' to inspect {tool_name} parameters.",
            ) from error
    _print_json(result, pretty=pretty)
    return 1 if _is_error_result(result) else 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--env-file",
        help="Load configuration from this .env file (overrides automatic .env discovery).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    init_cmd = sub.add_parser("init", help="Interactive/automated one-step setup and login.")
    init_cmd.add_argument("--url", help="Grafana base URL (https://grafana.example.com).")
    init_cmd.add_argument(
        "--name",
        default="grafana-lite",
        help="MCP server entry name for multi-instance setups (default: grafana-lite).",
    )
    init_cmd.add_argument(
        "--idp-host",
        action="append",
        default=[],
        help="Additional SSO identity-provider hostname.",
    )
    init_cmd.add_argument(
        "--no-persistent-profile",
        action="store_false",
        dest="persistent_profile",
        default=True,
        help="Do not configure a persistent browser profile for SSO cookies.",
    )
    init_cmd.add_argument(
        "--no-login",
        action="store_true",
        help="Skip interactive browser login during init.",
    )

    serve = sub.add_parser("serve", help="Run the read-only Grafana MCP server.")
    serve.add_argument("--enable-tempo", action="store_true", default=True)
    serve.add_argument("--disable-tempo", action="store_false", dest="enable_tempo")
    serve.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport protocol (default: stdio).",
    )
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for HTTP/SSE transports (default: 127.0.0.1).",
    )
    serve.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Bind port for HTTP/SSE transports (default: 8000).",
    )
    serve.add_argument(
        "--enabled-tools",
        action="append",
        default=[],
        help="Comma-separated tool names or categories to enable (allowlist).",
    )
    serve.add_argument(
        "--disable-tools",
        action="append",
        default=[],
        help="Comma-separated tool names or categories to disable (denylist).",
    )

    tools_cmd = sub.add_parser("tools", help="List available read-only tools offline.")
    tools_cmd.add_argument("--category", help="Filter tools by category name.")
    tools_cmd.add_argument("--enabled-tools", action="append", default=[])
    tools_cmd.add_argument("--disable-tools", action="append", default=[])
    tools_cmd.add_argument(
        "--json",
        action="store_true",
        dest="include_schema",
        help="Include full JSON input schemas for each tool.",
    )
    tools_cmd.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    call_cmd = sub.add_parser("call", help="Invoke any MCP tool directly from the CLI.")
    call_cmd.add_argument("tool_name", help="Tool name (e.g. grafana_search_dashboards).")
    call_cmd.add_argument("--args", dest="raw_args", help="JSON object of tool arguments.")
    call_cmd.add_argument(
        "--arg",
        action="append",
        default=[],
        help="Repeatable key=value tool argument.",
    )
    call_cmd.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    query_cmd = sub.add_parser("query", help="Run direct Grafana queries without MCP overhead.")
    query_sub = query_cmd.add_subparsers(dest="query_command", required=True)

    q_prom = query_sub.add_parser("prom", help="Run a PromQL query.")
    q_prom.add_argument("query", help="PromQL expression.")
    q_prom.add_argument("--uid", dest="datasource_uid")
    q_prom.add_argument("--name", dest="datasource_name")
    q_prom.add_argument("--start")
    q_prom.add_argument("--end")
    q_prom.add_argument("--step", type=int)
    q_prom.add_argument("--time")
    q_prom.add_argument("--mode", dest="result_mode", default="compact")
    q_prom.add_argument("--compare-offset")
    q_prom.add_argument("--topk", type=int, dest="topk_limit")
    q_prom.add_argument("--max-series", type=int)
    q_prom.add_argument("--max-points", type=int)
    q_prom.add_argument("--pretty", action="store_true")

    q_loki = query_sub.add_parser("loki", help="Run a LogQL query.")
    q_loki.add_argument("query", help="LogQL expression.")
    q_loki.add_argument("--uid", dest="datasource_uid")
    q_loki.add_argument("--name", dest="datasource_name")
    q_loki.add_argument("--start", default="now-15m")
    q_loki.add_argument("--end", default="now")
    q_loki.add_argument("--limit", type=int, default=100)
    q_loki.add_argument("--direction", choices=("backward", "forward"), default="backward")
    q_loki.add_argument("--instant", action="store_true")
    q_loki.add_argument("--mode", dest="result_mode", default="raw")
    q_loki.add_argument("--step", type=int)
    q_loki.add_argument("--pretty", action="store_true")

    q_tempo = query_sub.add_parser("tempo", help="Query Tempo traces, metrics, or diffs.")
    q_tempo.add_argument("--mode", default="search")
    q_tempo.add_argument("--uid", dest="datasource_uid")
    q_tempo.add_argument("--name", dest="datasource_name")
    q_tempo.add_argument("--trace-id")
    q_tempo.add_argument("--compare-trace-id")
    q_tempo.add_argument("--query")
    q_tempo.add_argument("--tag")
    q_tempo.add_argument("--start")
    q_tempo.add_argument("--end")
    q_tempo.add_argument("--limit", type=int, default=20)
    q_tempo.add_argument("--step", type=int)
    q_tempo.add_argument("--format", choices=("auto", "json"), default="auto")
    q_tempo.add_argument("--pretty", action="store_true")

    q_panel = query_sub.add_parser("panel", help="Execute one or more dashboard panels.")
    q_panel.add_argument("dashboard_uid", help="Dashboard UID.")
    q_panel.add_argument("--panel-id", type=int, action="append", default=[])
    q_panel.add_argument("--start")
    q_panel.add_argument("--end")
    q_panel.add_argument("--step", type=int)
    q_panel.add_argument("--var", action="append", default=[], help="Variable as key=value.")
    q_panel.add_argument("--mode", dest="result_mode", default="compact")
    q_panel.add_argument("--max-series", type=int)
    q_panel.add_argument("--pretty", action="store_true")

    q_ds = query_sub.add_parser(
        "ds", help="Run a generic read-only /api/ds/query or schema lookup."
    )
    q_ds.add_argument("datasource_uid", nargs="?", help="Datasource UID.")
    q_ds.add_argument("--name", dest="datasource_name")
    q_ds.add_argument("--mode", choices=("query", "schema"), default="query")
    q_ds.add_argument("--queries", help="JSON array of read-only query target objects.")
    q_ds.add_argument("--start")
    q_ds.add_argument("--end")
    q_ds.add_argument("--max-data-points", type=int)
    q_ds.add_argument("--org-id")
    q_ds.add_argument("--pretty", action="store_true")

    auth = sub.add_parser("auth")
    auth_sub = auth.add_subparsers(dest="auth_command", required=True)
    for name in ("login", "refresh"):
        login = auth_sub.add_parser(name)
        login.add_argument(
            "--idp-host",
            action="append",
            default=[],
            help="Identity-provider hostname or origin allowed only for this local sign-in.",
        )
        login.add_argument(
            "--persistent-profile",
            action="store_true",
            help=(
                "Persist browser profile in ~/.config/grafana-lite-mcp/browser-profile "
                "for fast SSO refresh."
            ),
        )
    status = auth_sub.add_parser("status")
    status.add_argument("--verify", action="store_true")
    logout = auth_sub.add_parser("logout")
    logout.add_argument(
        "--all",
        action="store_true",
        dest="purge_all",
        help="Also remove persistent browser profile.",
    )
    args = parser.parse_args()
    if args.env_file:
        os.environ["GRAFANA_ENV_FILE"] = args.env_file
    try:
        if args.command == "init":
            raise SystemExit(
                asyncio.run(
                    _run_init(
                        url=args.url,
                        idp_hosts=args.idp_host,
                        name=args.name,
                        persistent_profile=args.persistent_profile,
                        no_login=args.no_login,
                    )
                )
            )
        if args.command == "serve":
            from .server import create_server

            if not 1 <= args.port <= 65535:
                raise ToolError(
                    "INVALID_INPUT",
                    "Port must be between 1 and 65535.",
                    "Pass --port with a valid TCP port.",
                )
            if args.transport != "stdio" and args.host not in {"127.0.0.1", "localhost", "::1"}:
                print(
                    "Warning: binding HTTP transport to non-loopback host exposes local "
                    "Grafana credentials without authentication.",
                    file=sys.stderr,
                )
            os.environ.setdefault("GRAFANA_KEEPALIVE_INTERVAL_SECONDS", "300")
            os.environ.setdefault("GRAFANA_AUTO_REFRESH", "1")
            _configure_logging(load_config().log_level)
            enabled = _parse_csv_flags(args.enabled_tools, "GRAFANA_ENABLED_TOOLS")
            disabled = _parse_csv_flags(args.disable_tools, "GRAFANA_DISABLED_TOOLS")
            create_server(
                args.enable_tempo,
                enabled_tools=enabled,
                disabled_tools=disabled,
                host=args.host,
                port=args.port,
            ).run(transport=args.transport)
        elif args.command == "tools":
            enabled = _parse_csv_flags(args.enabled_tools, "GRAFANA_ENABLED_TOOLS")
            disabled = _parse_csv_flags(args.disable_tools, "GRAFANA_DISABLED_TOOLS")
            raise SystemExit(
                _list_tools_cli(
                    category=args.category,
                    enabled_tools=enabled,
                    disabled_tools=disabled,
                    include_schema=args.include_schema,
                    pretty=args.pretty,
                )
            )
        elif args.command == "call":
            raise SystemExit(
                asyncio.run(
                    _invoke_tool_cli(
                        args.tool_name,
                        raw_json_args=args.raw_args,
                        kv_args=args.arg,
                        pretty=args.pretty,
                    )
                )
            )
        elif args.command == "query":
            if args.query_command == "prom":
                explicit: dict[str, Any] = {
                    "query": args.query,
                    "datasource_uid": args.datasource_uid,
                    "datasource_name": args.datasource_name,
                    "start": args.start,
                    "end": args.end,
                    "step": args.step,
                    "time": args.time,
                    "result_mode": args.result_mode,
                    "compare_offset": args.compare_offset,
                    "topk_limit": args.topk_limit,
                    "max_series": args.max_series,
                    "max_points": args.max_points,
                }
                tool_name = "grafana_query_prometheus"
            elif args.query_command == "loki":
                explicit = {
                    "query": args.query,
                    "datasource_uid": args.datasource_uid,
                    "datasource_name": args.datasource_name,
                    "start": args.start,
                    "end": args.end,
                    "limit": args.limit,
                    "direction": args.direction,
                    "instant": args.instant,
                    "result_mode": args.result_mode,
                    "step": args.step,
                }
                tool_name = "grafana_query_loki"
            elif args.query_command == "tempo":
                explicit = {
                    "mode": args.mode,
                    "datasource_uid": args.datasource_uid,
                    "datasource_name": args.datasource_name,
                    "trace_id": args.trace_id,
                    "compare_trace_id": args.compare_trace_id,
                    "query": args.query,
                    "tag": args.tag,
                    "start": args.start,
                    "end": args.end,
                    "limit": args.limit,
                    "step": args.step,
                    "format": args.format,
                }
                tool_name = "grafana_query_tempo"
            elif args.query_command == "panel":
                panel_ids = args.panel_id if len(args.panel_id) > 1 else None
                panel_id = args.panel_id[0] if len(args.panel_id) == 1 else None
                explicit = {
                    "dashboard_uid": args.dashboard_uid,
                    "panel_id": panel_id,
                    "panel_ids": panel_ids,
                    "start": args.start,
                    "end": args.end,
                    "step": args.step,
                    "variables": _parse_var_pairs(args.var),
                    "result_mode": args.result_mode,
                    "max_series": args.max_series,
                }
                tool_name = "grafana_run_panel_query"
            else:
                parsed_queries: list[dict[str, Any]] | None = None
                if args.queries:
                    try:
                        loaded_q = json.loads(args.queries)
                    except json.JSONDecodeError as error:
                        raise ToolError(
                            "INVALID_INPUT",
                            "Invalid JSON passed to --queries.",
                            'Pass a JSON list, e.g. --queries \'[{"refId":"A"}]\'.',
                        ) from error
                    if not isinstance(loaded_q, list):
                        raise ToolError(
                            "INVALID_INPUT",
                            "--queries must be a JSON array of target objects.",
                            'Pass a JSON list, e.g. --queries \'[{"refId":"A"}]\'.',
                        )
                    parsed_queries = loaded_q
                explicit = {
                    "datasource_uid": args.datasource_uid,
                    "datasource_name": args.datasource_name,
                    "mode": args.mode,
                    "queries": parsed_queries,
                    "start": args.start,
                    "end": args.end,
                    "max_data_points": args.max_data_points,
                    "org_id": args.org_id,
                }
                tool_name = "grafana_query_datasource"
            raise SystemExit(
                asyncio.run(
                    _invoke_tool_cli(tool_name, explicit_params=explicit, pretty=args.pretty)
                )
            )
        elif args.auth_command in {"login", "refresh"}:
            raise SystemExit(
                asyncio.run(
                    _auth_login(
                        args.auth_command == "refresh",
                        args.idp_host,
                        persistent_profile=args.persistent_profile,
                    )
                )
            )
        elif args.auth_command == "status":
            raise SystemExit(_auth_status(args.verify))
        else:
            raise SystemExit(_auth_logout(purge_all=args.purge_all))
    except ToolError as error:
        print(f"{error.message} {error.hint}", file=sys.stderr)
        raise SystemExit(1) from None
