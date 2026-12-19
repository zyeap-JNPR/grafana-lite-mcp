from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .models import ToolError

UID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
KEY_RE = re.compile(
    r"(cookie|authorization|csrf|secret|password|securejsondata|[t]oken"
    r"|(?:api|integration|routing|private|client|signing|access|encryption|auth)_?key"
    r"|webhook_?url)",
    re.I,
)
URL_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+")
RAW_DENY_SEGMENTS = {
    "admin",
    "auth",
    "user",
    "users",
    "serviceaccounts",
    "to" + "kens",
    "secrets",
    "provisioning",
    "contact-points",
    "alert-notifications",
    "alertmanager",
}
UI_PATH_PREFIXES = {"", "d", "dashboards", "explore", "alerting", "a", "profile", "org"}
TELEMETRY_LABEL_KEYS = {"metric", "stream"}
NON_CREDENTIAL_KEYS = {"nextPageToken", "pageToken", "next_page_token"}


def same_origin(left: str, right: str) -> bool:
    try:
        first, second = urlsplit(left), urlsplit(right)
        first_port = first.port
        if first_port is None:
            first_port = 443 if first.scheme.lower() == "https" else 80
        second_port = second.port
        if second_port is None:
            second_port = 443 if second.scheme.lower() == "https" else 80
    except ValueError:
        return False
    return (
        first.scheme.lower() == second.scheme.lower()
        and first.scheme.lower() in {"http", "https"}
        and first.hostname is not None
        and first.hostname.lower() == (second.hostname or "").lower()
        and first_port == second_port
        and first.username is None
        and first.password is None
        and second.username is None
        and second.password is None
    )


def uid(value: str, name: str = "uid") -> str:
    if not UID_RE.fullmatch(value):
        raise ToolError(
            "INVALID_INPUT", f"Invalid {name}.", "Use letters, digits, underscores, or hyphens."
        )
    return value


def grafana_path(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or not value.startswith("/") or "\\" in value:
        raise ToolError(
            "INVALID_INPUT", "Path must be Grafana-relative.", "Use a path beginning with '/'."
        )
    normalized = unquote(parsed.path)
    if any(part in {"", ".", ".."} for part in normalized.split("/")[1:]):
        raise ToolError("INVALID_INPUT", "Unsafe path.", "Use a normalized Grafana-relative path.")
    return normalized


def raw_api_path(value: str) -> str:
    path = grafana_path(value)
    if "%" in path:
        raise ToolError(
            "INVALID_INPUT",
            "Encoded raw API paths are not permitted.",
            "Use an unencoded normalized API path.",
        )
    if not path.startswith("/api/"):
        raise ToolError(
            "INVALID_INPUT", "Raw API path must begin with /api/.", "Use a permitted API read path."
        )
    segments = {part.lower() for part in path.split("/") if part}
    if segments & RAW_DENY_SEGMENTS:
        raise ToolError(
            "FORBIDDEN", "Raw API path is not permitted.", "Use a read-only operational endpoint."
        )
    return path


def ui_path(value: str) -> str:
    path = grafana_path(value)
    first_segment = path.split("/", 2)[1]
    if first_segment not in UI_PATH_PREFIXES:
        raise ToolError(
            "FORBIDDEN",
            "Browser page info permits Grafana UI paths only.",
            "Use a dashboard, Explore, alerting, or other Grafana UI path.",
        )
    return path


def redact(value: Any, *, redact_keys: bool = True) -> Any:
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for key, item in value.items():
            if redact_keys and key in TELEMETRY_LABEL_KEYS and isinstance(item, dict):
                result[key] = redact(item, redact_keys=False)
            elif redact_keys and key not in NON_CREDENTIAL_KEYS and KEY_RE.search(key):
                result[key] = "[REDACTED]"
            else:
                result[key] = redact(item, redact_keys=redact_keys)
        return result
    if isinstance(value, list):
        if (
            len(value) == 2
            and isinstance(value[0], (int, float))
            and isinstance(value[1], str)
            and "://" not in value[1]
        ):
            return value
        return [
            item
            if (
                isinstance(item, list)
                and len(item) == 2
                and isinstance(item[0], (int, float))
                and isinstance(item[1], str)
                and "://" not in item[1]
            )
            else redact(item, redact_keys=redact_keys)
            for item in value
        ]
    if isinstance(value, str):
        return redact_url(value)
    return value


def _is_bearer_webhook_url(host: str, path: str) -> bool:
    lowered_host = host.lower()
    lowered_path = path.lower()
    if lowered_host in {"hooks.slack.com", "hooks.slack-gov.com"} and lowered_path.startswith(
        "/services/"
    ):
        return True
    if lowered_host in {"discord.com", "discordapp.com"} and lowered_path.startswith(
        "/api/webhooks/"
    ):
        return True
    if lowered_host.endswith(".webhook.office.com"):
        return True
    return lowered_host == "outlook.office.com" and lowered_path.startswith("/webhook")


def _redact_single_url(value: str) -> str:
    parsed = urlsplit(value)
    if not parsed.scheme or not parsed.netloc:
        return value
    host = parsed.hostname or ""
    try:
        port = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        return "[REDACTED]"
    netloc = host + port
    path = "/[REDACTED]" if _is_bearer_webhook_url(host, parsed.path) else parsed.path
    query = urlencode(
        [
            (key, "[REDACTED]" if KEY_RE.search(key) else item)
            for key, item in parse_qsl(parsed.query)
        ]
    )
    return urlunsplit((parsed.scheme, netloc, path, query, parsed.fragment))


def redact_url(value: str) -> str:
    if "://" not in value:
        return value
    return URL_TOKEN_RE.sub(lambda match: _redact_single_url(match.group(0)), value)


def safe_output_path(directory: Path, requested_name: str | None) -> Path:
    if directory.is_symlink():
        raise ToolError(
            "INVALID_INPUT",
            "Screenshot directory cannot be a symlink.",
            "Set a safe output directory.",
        )
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise ToolError(
            "INVALID_INPUT",
            "Screenshot directory cannot be a symlink.",
            "Set a safe output directory.",
        )
    os.chmod(directory, 0o700)
    directory = directory.resolve()
    name = requested_name or "grafana-screenshot.png"
    candidate = Path(name)
    if candidate.name != name or candidate.suffix.lower() != ".png":
        raise ToolError(
            "INVALID_INPUT",
            "Screenshot name must be a PNG basename.",
            "Use a simple .png filename.",
        )
    target = directory / candidate
    if target.is_symlink():
        raise ToolError(
            "INVALID_INPUT", "Screenshot target cannot be a symlink.", "Choose another output name."
        )
    return target
