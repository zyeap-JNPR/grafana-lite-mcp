from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from grafana_lite_mcp.browser import (
    _browser_auth_headers,
    _screenshot_url,
    _wait_for_stable_dashboard,
    render_url,
)
from grafana_lite_mcp.config import Config
from grafana_lite_mcp.models import ToolError


def _config(tmp_path: Path) -> Config:
    return Config(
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


def test_render_url_solo_panel_with_params(tmp_path: Path) -> None:
    path, params = render_url(
        _config(tmp_path),
        "dash-1",
        7,
        "now-1h",
        "now",
        {"cluster": "prod/us", "env": ["prod", "staging"]},
        1200,
        600,
        "dark",
        org_id=2,
    )
    assert path == "/render/d-solo/dash-1"
    assert params == {
        "width": "1200",
        "height": "600",
        "panelId": "7",
        "from": "now-1h",
        "to": "now",
        "theme": "dark",
        "orgId": "2",
        "var-cluster": "prod/us",
        "var-env": ["prod", "staging"],
    }


def test_render_url_full_dashboard_defaults(tmp_path: Path) -> None:
    path, params = render_url(
        _config(tmp_path),
        "overview_01",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    assert path == "/render/d/overview_01"
    assert params == {"width": "1440", "height": "900"}


@pytest.mark.parametrize("org_id,expected", [(1, "1"), (42, "42"), ("3", "3"), ("07", "7")])
def test_render_url_accepts_valid_org_id(tmp_path: Path, org_id: int | str, expected: str) -> None:
    _, params = render_url(
        _config(tmp_path), "dash-1", None, None, None, None, None, None, None, org_id=org_id
    )
    assert params["orgId"] == expected


@pytest.mark.parametrize(
    "org_id", [0, -1, True, False, "0", "-5", "abc", "", "1.5", " 1 ", "\u0661"]
)
def test_render_url_rejects_invalid_org_id(tmp_path: Path, org_id: object) -> None:
    with pytest.raises(ToolError) as exc_info:
        render_url(
            _config(tmp_path),
            "dash-1",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            org_id=org_id,  # type: ignore[arg-type]
        )
    assert exc_info.value.error_code == "INVALID_INPUT"


def test_render_url_rejects_invalid_uid_and_dimensions(tmp_path: Path) -> None:
    config = _config(tmp_path)
    with pytest.raises(ToolError) as exc_uid:
        render_url(config, "../admin", None, None, None, None, None, None, None)
    assert exc_uid.value.error_code == "INVALID_INPUT"

    with pytest.raises(ToolError) as exc_width:
        render_url(config, "dash-1", None, None, None, None, 100, 900, None)
    assert exc_width.value.error_code == "INVALID_INPUT"

    with pytest.raises(ToolError) as exc_theme:
        render_url(config, "dash-1", None, None, None, None, None, None, "sepia")
    assert exc_theme.value.error_code == "INVALID_INPUT"


def test_screenshot_url_includes_validated_org_id(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert (
        _screenshot_url(config, "dash", 7, "now-1h", "now", None, "light", org_id=3)
        == "https://grafana.example.com/d/dash?viewPanel=7&from=now-1h&to=now&theme=light&orgId=3"
    )
    assert (
        _screenshot_url(config, "dash", None, None, None, None, None, org_id="5")
        == "https://grafana.example.com/d/dash?orgId=5"
    )
    assert (
        _screenshot_url(config, "dash", None, None, None, None, None)
        == "https://grafana.example.com/d/dash"
    )


def test_screenshot_url_rejects_invalid_org_id(tmp_path: Path) -> None:
    with pytest.raises(ToolError) as exc_info:
        _screenshot_url(_config(tmp_path), "dash", None, None, None, None, None, org_id="0")
    assert exc_info.value.error_code == "INVALID_INPUT"


@pytest.mark.asyncio
async def test_wait_for_stable_dashboard_tolerates_loading_indicator_timeout() -> None:
    page = MagicMock()
    page.wait_for_function = AsyncMock(side_effect=[None, None, TimeoutError("still spinning")])
    page.wait_for_timeout = AsyncMock()

    await _wait_for_stable_dashboard(page, 10_000)

    assert page.wait_for_function.await_count == 3
    spinner_call = page.wait_for_function.await_args_list[2]
    assert spinner_call.kwargs["timeout"] == 4000
    assert ".panel-loading" in spinner_call.kwargs["arg"]
    page.wait_for_timeout.assert_awaited_once_with(250)


def test_browser_auth_headers_org_override(tmp_path: Path) -> None:
    cfg = Config(
        "https://grafana.example.com/",
        tmp_path / "state.json",
        None,
        "grafana_session",
        None,
        "1",
        tmp_path / "shots",
        7,
        10,
        "INFO",
    )
    assert _browser_auth_headers(cfg, org_id="2") == {"X-Grafana-Org-Id": "2"}
    assert _browser_auth_headers(cfg, org_id=None) == {"X-Grafana-Org-Id": "1"}
