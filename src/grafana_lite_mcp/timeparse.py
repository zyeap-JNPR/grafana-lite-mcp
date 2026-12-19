from __future__ import annotations

import math
import re
from datetime import UTC, datetime, timedelta

from .models import ToolError

UNIT_SECONDS: dict[str, float] = {
    "ms": 0.001,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
    "d": 86400.0,
    "w": 604800.0,
    "M": 30 * 86400.0,
    "y": 365 * 86400.0,
}
DURATION_TOKEN_RE = re.compile(r"(\d+(?:\.\d+)?)(ms|[smhdwMy])")
EPOCH_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
DATE_MATH_TOKEN_RE = re.compile(r"([+-](?:\d+(?:\.\d+)?(?:ms|[smhdwMy]))+|/[smhdwMy])")


def _parse_raw_duration(value: str) -> timedelta:
    matches = list(DURATION_TOKEN_RE.finditer(value))
    if not matches or "".join(match.group(0) for match in matches) != value:
        raise ToolError(
            "INVALID_INPUT",
            "Invalid duration.",
            "Use a positive duration such as 1h, 1h30m, 7d, or 2w.",
        )
    seconds = sum(float(match.group(1)) * UNIT_SECONDS[match.group(2)] for match in matches)
    return timedelta(seconds=seconds)


def _round_time(value: datetime, unit: str, *, round_up: bool = False) -> datetime:
    utc_val = value.astimezone(UTC)
    if unit == "s":
        floored = utc_val.replace(microsecond=0)
        next_start = floored + timedelta(seconds=1)
    elif unit == "m":
        floored = utc_val.replace(second=0, microsecond=0)
        next_start = floored + timedelta(minutes=1)
    elif unit == "h":
        floored = utc_val.replace(minute=0, second=0, microsecond=0)
        next_start = floored + timedelta(hours=1)
    elif unit == "d":
        floored = utc_val.replace(hour=0, minute=0, second=0, microsecond=0)
        next_start = floored + timedelta(days=1)
    elif unit == "w":
        start_of_week = utc_val - timedelta(days=utc_val.weekday())
        floored = start_of_week.replace(hour=0, minute=0, second=0, microsecond=0)
        next_start = floored + timedelta(days=7)
    elif unit == "M":
        floored = utc_val.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        next_start = (
            floored.replace(year=floored.year + 1, month=1)
            if floored.month == 12
            else floored.replace(month=floored.month + 1)
        )
    elif unit == "y":
        floored = utc_val.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
        next_start = floored.replace(year=floored.year + 1)
    else:
        return utc_val
    return next_start - timedelta(microseconds=1) if round_up else floored


def parse_duration(value: str, *, max_days: int = 365) -> timedelta:
    duration = _parse_raw_duration(value)
    if duration <= timedelta(0) or duration > timedelta(days=max_days):
        raise ToolError(
            "INVALID_INPUT",
            "Duration is outside the permitted range.",
            f"Use a duration no greater than {max_days} days.",
        )
    return duration


def parse_time(
    value: str | int | float | None, *, default: datetime, round_up: bool = False
) -> datetime:
    if value is None:
        return default
    text = str(value).strip()
    if isinstance(value, (int, float)) or EPOCH_RE.fullmatch(text):
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ToolError(
                "INVALID_INPUT",
                f"Unsupported time value: {value}.",
                "Use a non-negative epoch timestamp, RFC3339, or Grafana date-math.",
            )
        if number >= 1e17:
            number /= 1e9
        elif number >= 1e14:
            number /= 1e6
        elif number >= 1e11:
            number /= 1e3
        try:
            return datetime.fromtimestamp(number, UTC)
        except (OverflowError, OSError, ValueError) as error:
            raise ToolError(
                "INVALID_INPUT",
                f"Unsupported time value: {value}.",
                "Use a valid epoch timestamp, RFC3339, or Grafana date-math.",
            ) from error
    if text == "now":
        return default
    if text.startswith("now"):
        rest = text[3:]
        matches = list(DATE_MATH_TOKEN_RE.finditer(rest))
        if matches and "".join(match.group(0) for match in matches) == rest:
            result = default
            for match in matches:
                token = match.group(0)
                if token.startswith("/"):
                    result = _round_time(result, token[1:], round_up=round_up)
                else:
                    delta = _parse_raw_duration(token[1:])
                    result = result - delta if token[0] == "-" else result + delta
            return result
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise ToolError(
            "INVALID_INPUT", "Invalid time.", "Use RFC3339, epoch seconds/milliseconds, or now-1h."
        ) from error
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def time_range(
    start: str | int | float | None,
    end: str | int | float | None,
    max_days: int,
    *,
    anchor: datetime | None = None,
) -> tuple[datetime, datetime]:
    now = anchor or datetime.now(UTC)
    begin, finish = (
        parse_time(start, default=now) if start is not None else now - timedelta(hours=1),
        parse_time(end, default=now, round_up=True),
    )
    if begin >= finish:
        raise ToolError(
            "INVALID_INPUT", "Start time must precede end time.", "Use a non-inverted time range."
        )
    if finish - begin > timedelta(days=max_days):
        raise ToolError(
            "INVALID_INPUT",
            "Time range exceeds configured lookback.",
            f"Use at most {max_days} days; query equal windows separately or use compare.",
            {
                "requested_span_seconds": (finish - begin).total_seconds(),
                "max_span_seconds": max_days * 86400,
            },
        )
    return begin, finish
