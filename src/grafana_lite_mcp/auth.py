from __future__ import annotations

import stat
import time
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .cookies import Cookie, extra_cookies, extract_cookies
from .models import ToolError
from .storage_state import read_state

ROTATION_STALE_SECONDS = 6 * 24 * 60 * 60


def _split_cookies(cookies: list[Cookie], now: float) -> tuple[list[Cookie], list[Cookie]]:
    valid: list[Cookie] = []
    expired: list[Cookie] = []
    for item in cookies:
        if item.expires > 0 and item.expires <= now:
            expired.append(item)
        else:
            valid.append(item)
    return valid, expired


@dataclass
class AuthState:
    cookies: list[Cookie]
    mtime_ns: int | None
    expired_at: str | None


class AuthManager:
    def __init__(self, config: Config) -> None:
        self.config = config
        self._state: AuthState | None = None
        self._invalid_until = 0.0
        self._invalid_error: ToolError | None = None

    def clear_invalid(self) -> None:
        self._invalid_until = 0
        self._invalid_error = None

    def invalidate(self, error: ToolError) -> None:
        self._invalid_error, self._invalid_until = error, time.monotonic() + 5

    def local_status(self) -> dict[str, object]:
        now = time.time()
        state_status = self._state_status(now)
        if self.config.token:
            return {
                "authenticated": True,
                "auth_mode": "token",
                "cookie_expiry_only": False,
                "session_verified": False,
                **state_status,
                "host": self.config.host,
                "applicable_cookie_count": 0,
                "earliest_expiry": None,
                "remaining_lifetime_seconds": None,
                "expires_soon": False,
            }
        try:
            cookies = self._local_cookies()
        except ToolError as error:
            return {
                "authenticated": False,
                "cookie_expiry_only": True,
                "session_verified": False,
                **state_status,
                "host": self.config.host,
                "applicable_cookie_count": 0,
                "earliest_expiry": None,
                "remaining_lifetime_seconds": None,
                "expires_soon": False,
                "error_code": error.error_code,
                "message": error.message,
                "action_required": error.hint,
            }

        valid, expired = _split_cookies(cookies, now)
        session_name = self.config.session_cookie_name
        session_expired = any(item.name == session_name for item in expired) and not any(
            item.name == session_name for item in valid
        )
        expiry = min((item.expires for item in valid if item.expires > 0), default=None)
        remaining = max(0.0, expiry - now) if expiry is not None else None
        authenticated = bool(valid) and not session_expired
        result: dict[str, object] = {
            "authenticated": authenticated,
            "cookie_expiry_only": True,
            "session_verified": False,
            **state_status,
            "host": self.config.host,
            "applicable_cookie_count": len(valid),
            "earliest_expiry": expiry,
            "remaining_lifetime_seconds": remaining,
            "expires_soon": authenticated and expiry is not None and 0 < expiry - now <= 900,
        }
        if not authenticated:
            result.update(
                {
                    "error_code": "AUTH_EXPIRED",
                    "message": "Grafana session expired or missing.",
                    "action_required": (
                        "Call grafana_auth_status(refresh_if_expired=True) or run: "
                        "grafana-lite-mcp auth refresh"
                        if state_status["state_exists"]
                        else "Call grafana_auth_status(refresh_if_expired=True) or run: "
                        "grafana-lite-mcp auth login"
                    ),
                }
            )
        return result

    def _state_status(self, now: float) -> dict[str, object]:
        try:
            info = self.config.state_path.lstat()
        except FileNotFoundError:
            return {
                "state_exists": False,
                "state_permissions": None,
                "storage_state_mtime": None,
                "storage_state_age_seconds": None,
                "rotation_stale": False,
            }
        age = max(0.0, now - info.st_mtime)
        return {
            "state_exists": True,
            "state_permissions": f"{stat.S_IMODE(info.st_mode):04o}",
            "storage_state_mtime": info.st_mtime,
            "storage_state_age_seconds": age,
            "rotation_stale": age >= ROTATION_STALE_SECONDS,
        }

    def _local_cookies(self) -> list[Cookie]:
        path = self.config.state_path
        cookies = (
            extract_cookies(read_state(path), self.config.url)
            if path.exists(follow_symlinks=False)
            else self._fallback_cookies()
        )
        return cookies

    @property
    def state_mtime_ns(self) -> int | None:
        return self._state.mtime_ns if self._state else None

    def cookies(self) -> list[Cookie]:
        path = self.config.state_path
        try:
            mtime = path.lstat().st_mtime_ns
        except FileNotFoundError:
            mtime = None
        if self._state is None or self._state.mtime_ns != mtime:
            self.clear_invalid()
            self._state = self._load(path, mtime)
        if self._invalid_error and time.monotonic() < self._invalid_until:
            raise self._invalid_error
        if not self._state.cookies:
            error = self._expired_error(None)
            self.invalidate(error)
            raise error
        valid, expired = _split_cookies(self._state.cookies, time.time())
        session_name = self.config.session_cookie_name
        session_expired = any(item.name == session_name for item in expired) and not any(
            item.name == session_name for item in valid
        )
        if not valid or session_expired:
            if session_expired:
                expiry: float | None = min(
                    item.expires for item in expired if item.name == session_name
                )
            elif expired:
                expiry = min(item.expires for item in expired)
            else:
                expiry = None
            error = self._expired_error(expiry)
            self.invalidate(error)
            raise error
        return valid

    def reload_cookies(self) -> list[Cookie]:
        """Discard cached state so a concurrent local refresh is immediately visible."""
        self._state = None
        self.clear_invalid()
        return self.cookies()

    def _load(self, path: Path, mtime: int | None) -> AuthState:
        if path.exists(follow_symlinks=False):
            content = read_state(path)
            cookies = extract_cookies(content, self.config.url)
        else:
            cookies = self._fallback_cookies()
        return AuthState(cookies, mtime, None)

    def _fallback_cookies(self) -> list[Cookie]:
        cookies: list[Cookie] = []
        if self.config.session:
            cookies.append(
                Cookie(
                    self.config.session_cookie_name,
                    self.config.session,
                    self.config.host,
                    "/",
                    self.config.url.startswith("https://"),
                    -1,
                )
            )
        if self.config.extra_cookies:
            try:
                cookies.extend(extra_cookies(self.config.extra_cookies, self.config.url))
            except (ValueError, TypeError) as error:
                raise ToolError(
                    "INVALID_INPUT",
                    "Extra cookies must be a JSON object.",
                    "Correct GRAFANA_EXTRA_COOKIES.",
                ) from error
        return cookies

    def _expired_error(self, expiry: float | None) -> ToolError:
        details: dict[str, object] = {
            "storage_state_path": str(self.config.state_path),
            "grafana_host": self.config.host,
            "cookie_present": bool(self._state and self._state.cookies),
        }
        if expiry:
            details["expired_at"] = expiry
        return ToolError(
            "AUTH_EXPIRED",
            "Grafana session expired or missing.",
            (
                "Call grafana_auth_status(refresh_if_expired=True) or run: "
                "grafana-lite-mcp auth refresh"
                if self.config.state_path.exists()
                else "Call grafana_auth_status(refresh_if_expired=True) or run: "
                "grafana-lite-mcp auth login"
            ),
            details,
        )
