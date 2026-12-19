from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

from .models import ToolError


@contextmanager
def state_lock(path: Path, purpose: Literal["login", "write"]) -> Iterator[None]:
    """Use a private, nonblocking process lock; never unlink a shared lock inode."""
    import fcntl

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = path.with_name(f"{path.name}.{purpose}.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ToolError(
                "AUTH_INSECURE_STATE",
                "Authentication lock permissions are unsafe.",
                "Use private regular lock files with mode 0600.",
            )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ToolError(
                "AUTH_BUSY",
                "Another authentication operation is in progress.",
                "Wait for it to finish before retrying.",
            ) from error
        yield
    finally:
        os.close(fd)


def read_state(path: Path) -> dict[str, Any]:
    try:
        info = path.lstat()
    except FileNotFoundError as error:
        raise ToolError(
            "AUTH_MISSING",
            "Grafana session expired or missing.",
            "Run: grafana-lite-mcp auth login",
        ) from error
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077:
        raise ToolError(
            "AUTH_INSECURE_STATE",
            "Storage state file permissions are unsafe.",
            "Set mode 0600 on the storage state file.",
        )
    try:
        content: object = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ToolError(
            "AUTH_STATE_ERROR",
            "Storage state could not be read.",
            "Check local file access.",
        ) from error
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise _invalid_state() from error
    if not isinstance(content, dict) or not isinstance(content.get("cookies"), list):
        raise _invalid_state()
    for cookie in content.get("cookies", []):
        if (
            not isinstance(cookie, dict)
            or not all(isinstance(cookie.get(key), str) for key in ("name", "value"))
            or not all(isinstance(cookie.get(key, ""), str) for key in ("domain", "path"))
            or not isinstance(cookie.get("secure", False), bool)
            or isinstance(cookie.get("expires"), bool)
            or not isinstance(cookie.get("expires", -1), (int, float))
        ):
            raise _invalid_state()
        try:
            finite = math.isfinite(cookie.get("expires", -1))
        except OverflowError:
            finite = False
        if not finite:
            raise _invalid_state()
    return content


def _invalid_state() -> ToolError:
    return ToolError(
        "AUTH_INVALID_STATE",
        "Storage state is invalid.",
        "Repair the local state file or explicitly run auth login.",
    )


def write_state(path: Path, content: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".state-", text=True)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(content, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
