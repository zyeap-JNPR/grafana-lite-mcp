from __future__ import annotations

from datetime import UTC, datetime

import pytest

from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.timeparse import parse_time

ANCHOR = datetime(2026, 2, 10, 12, 30, 45, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("1700000000.5", datetime(2023, 11, 14, 22, 13, 20, 500000, tzinfo=UTC)),
        (1700000000.5, datetime(2023, 11, 14, 22, 13, 20, 500000, tzinfo=UTC)),
        ("1700000000500", datetime(2023, 11, 14, 22, 13, 20, 500000, tzinfo=UTC)),
        (1700000000500, datetime(2023, 11, 14, 22, 13, 20, 500000, tzinfo=UTC)),
        ("1700000000500000", datetime(2023, 11, 14, 22, 13, 20, 500000, tzinfo=UTC)),
        ("1700000000500000000", datetime(2023, 11, 14, 22, 13, 20, 500000, tzinfo=UTC)),
    ],
)
def test_parse_time_epoch_scales(value: str | int | float, expected: datetime) -> None:
    assert parse_time(value, default=ANCHOR) == expected


@pytest.mark.parametrize(
    "value",
    ["-1", -1, float("inf"), float("nan"), "9" * 25, 10**25],
)
def test_parse_time_rejects_invalid_or_out_of_range_epochs(value: str | int | float) -> None:
    with pytest.raises(ToolError, match="Unsupported time value"):
        parse_time(value, default=ANCHOR)


@pytest.mark.parametrize(
    ("expr", "round_up", "expected"),
    [
        ("now", False, ANCHOR),
        ("now-1h", False, datetime(2026, 2, 10, 11, 30, 45, tzinfo=UTC)),
        ("now/d", False, datetime(2026, 2, 10, 0, 0, 0, tzinfo=UTC)),
        ("now/d", True, datetime(2026, 2, 10, 23, 59, 59, 999999, tzinfo=UTC)),
        ("now-1d/d", False, datetime(2026, 2, 9, 0, 0, 0, tzinfo=UTC)),
        ("now-1d/d", True, datetime(2026, 2, 9, 23, 59, 59, 999999, tzinfo=UTC)),
        ("now/M", True, datetime(2026, 2, 28, 23, 59, 59, 999999, tzinfo=UTC)),
        ("now-1d/d+6h", False, datetime(2026, 2, 9, 6, 0, 0, tzinfo=UTC)),
        ("now/d-1h", False, datetime(2026, 2, 9, 23, 0, 0, tzinfo=UTC)),
        ("now-7d/w+2h", False, datetime(2026, 2, 2, 2, 0, 0, tzinfo=UTC)),
    ],
)
def test_parse_time_chained_date_math(expr: str, round_up: bool, expected: datetime) -> None:
    assert parse_time(expr, default=ANCHOR, round_up=round_up) == expected


def test_parse_time_rejects_malformed_date_math() -> None:
    with pytest.raises(ToolError, match="Invalid time"):
        parse_time("now-1d/d+bad", default=ANCHOR)
