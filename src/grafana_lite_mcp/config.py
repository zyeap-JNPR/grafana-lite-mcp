from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import find_dotenv, load_dotenv

from .models import ToolError

MAX_LOOKBACK_DAYS = 365


@dataclass(frozen=True)
class Config:
    url: str
    state_path: Path
    session: str | None
    session_cookie_name: str
    extra_cookies: str | None
    org_id: str | None
    screenshot_dir: Path
    max_lookback_days: int
    timeout_seconds: float
    log_level: str
    token: str | None = None
    browser_profile_dir: Path | None = None
    keepalive_interval_seconds: float = 0.0
    auto_refresh: bool = False

    @property
    def origin(self) -> str:
        parsed = urlsplit(self.url)
        return f"{parsed.scheme}://{parsed.netloc}"

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""


def validate_url(url: str) -> str:
    cleaned = url.strip()
    try:
        parsed = urlsplit(cleaned)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ToolError(
            "INVALID_INPUT",
            "GRAFANA_URL must be an absolute HTTP URL without credentials, query, or fragment.",
            "Set GRAFANA_URL to the Grafana origin, optionally with a path prefix.",
        ) from None
    if (
        parsed.scheme not in {"http", "https"}
        or not hostname
        or port == 0
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ToolError(
            "INVALID_INPUT",
            "GRAFANA_URL must be an absolute HTTP URL without credentials, query, or fragment.",
            "Set GRAFANA_URL to the Grafana origin, optionally with a path prefix.",
        )
    return cleaned.rstrip("/") + "/"


@lru_cache
def load_config() -> Config:
    env_file = os.environ.get("GRAFANA_ENV_FILE")
    if env_file:
        load_dotenv(Path(env_file).expanduser())
    else:
        working_directory_env = find_dotenv(usecwd=True)
        config_env = Path.home() / ".config/grafana-lite-mcp/.env"
        load_dotenv(working_directory_env or config_env)
        if (
            working_directory_env
            and not os.environ.get("GRAFANA_URL")
            and config_env.exists(follow_symlinks=False)
        ):
            load_dotenv(config_env)
    url = validate_url(os.environ.get("GRAFANA_URL", ""))
    try:
        timeout = float(os.environ.get("GRAFANA_HTTP_TIMEOUT_SECONDS", "10"))
    except ValueError as error:
        raise ToolError(
            "INVALID_INPUT",
            "HTTP timeout must be a number.",
            "Set GRAFANA_HTTP_TIMEOUT_SECONDS to a number from 0 through 30.",
        ) from error
    if not 0 < timeout <= 30:
        raise ToolError(
            "INVALID_INPUT",
            "HTTP timeout must be between 0 and 30 seconds.",
            "Adjust GRAFANA_HTTP_TIMEOUT_SECONDS.",
        )
    try:
        max_lookback_days = int(os.environ.get("GRAFANA_MAX_LOOKBACK_DAYS", "7"))
    except ValueError as error:
        raise ToolError(
            "INVALID_INPUT",
            "Maximum lookback must be a whole number.",
            f"Set GRAFANA_MAX_LOOKBACK_DAYS from 1 through {MAX_LOOKBACK_DAYS}.",
        ) from error
    if not 1 <= max_lookback_days <= MAX_LOOKBACK_DAYS:
        raise ToolError(
            "INVALID_INPUT",
            f"Maximum lookback must be from 1 through {MAX_LOOKBACK_DAYS} days.",
            f"Adjust GRAFANA_MAX_LOOKBACK_DAYS to 1 through {MAX_LOOKBACK_DAYS}.",
        )
    raw_profile = os.environ.get("GRAFANA_BROWSER_PROFILE_DIR", "").strip()
    raw_keepalive = os.environ.get("GRAFANA_KEEPALIVE_INTERVAL_SECONDS", "").strip()
    try:
        keepalive_interval = float(raw_keepalive) if raw_keepalive else 0.0
    except ValueError as error:
        raise ToolError(
            "INVALID_INPUT",
            "Keepalive interval must be a number.",
            "Set GRAFANA_KEEPALIVE_INTERVAL_SECONDS to a non-negative number.",
        ) from error
    if keepalive_interval < 0:
        raise ToolError(
            "INVALID_INPUT",
            "Keepalive interval must be non-negative.",
            "Set GRAFANA_KEEPALIVE_INTERVAL_SECONDS to 0 or greater.",
        )
    raw_auto_refresh = os.environ.get("GRAFANA_AUTO_REFRESH", "").strip().lower()
    if raw_auto_refresh in {"", "0", "false", "no", "off"}:
        auto_refresh = False
    elif raw_auto_refresh in {"1", "true", "yes", "on"}:
        auto_refresh = True
    else:
        raise ToolError(
            "INVALID_INPUT",
            "Auto-refresh setting must be a boolean.",
            "Set GRAFANA_AUTO_REFRESH to 1/0 or true/false.",
        )
    token = (
        os.environ.get("GRAFANA_TOKEN") or os.environ.get("GRAFANA_SERVICE_ACCOUNT_TOKEN") or ""
    ).strip() or None
    return Config(
        url=url.rstrip("/") + "/",
        state_path=Path(
            os.environ.get(
                "GRAFANA_STORAGE_STATE_PATH", "~/.config/grafana-lite-mcp/storage-state.json"
            )
        ).expanduser(),
        session=os.environ.get("GRAFANA_SESSION") or None,
        session_cookie_name=os.environ.get("GRAFANA_SESSION_COOKIE_NAME", "grafana_session"),
        extra_cookies=os.environ.get("GRAFANA_EXTRA_COOKIES") or None,
        org_id=os.environ.get("GRAFANA_ORG_ID") or None,
        screenshot_dir=Path(
            os.environ.get("GRAFANA_SCREENSHOT_DIR", "~/grafana-lite-mcp-screenshots")
        ).expanduser(),
        max_lookback_days=max_lookback_days,
        timeout_seconds=timeout,
        log_level=os.environ.get("GRAFANA_LOG_LEVEL", "INFO").upper(),
        token=token,
        browser_profile_dir=Path(raw_profile).expanduser() if raw_profile else None,
        keepalive_interval_seconds=keepalive_interval,
        auto_refresh=auto_refresh,
    )
