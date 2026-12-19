from __future__ import annotations

from pathlib import Path

import pytest

from grafana_lite_mcp.models import ToolError
from grafana_lite_mcp.security import (
    raw_api_path,
    redact,
    safe_output_path,
    same_origin,
    ui_path,
)
from grafana_lite_mcp.timeparse import time_range


def test_recursive_redaction() -> None:
    assert redact({"nested": [{"password": "x"}], "safe": "ok"}) == {
        "nested": [{"password": "[REDACTED]"}],
        "safe": "ok",
    }


def test_redaction_strips_url_userinfo_and_sensitive_query_values() -> None:
    assert redact(
        {"url": "https://alice:private@example.test/hook?api_token=private&region=us"}
    ) == {"url": "https://example.test/hook?api_token=%5BREDACTED%5D&region=us"}
    assert redact(
        {"endpoint": "https://alice:private@example.test/hook?secret=private&region=us"}
    ) == {"endpoint": "https://example.test/hook?secret=%5BREDACTED%5D&region=us"}


@pytest.mark.parametrize(
    "path",
    [
        "/api/admin/x",
        "/api/users",
        "/api/../x",
        "https://bad.example/api/x",
        "/api/v1/provisioning/contact-points",
        "/api/alertmanager/grafana/config/api/v1/alerts",
        "/api/alert-notifications",
    ],
)
def test_raw_api_blocks_unsafe_paths(path: str) -> None:
    with pytest.raises(ToolError):
        raw_api_path(path)


def test_raw_api_blocks_double_encoded_path() -> None:
    with pytest.raises(ToolError):
        raw_api_path("/api/%2561dmin/settings")


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("https://grafana.example.com/a", "https://grafana.example.com/b", True),
        ("https://grafana.example.com:443/a", "https://grafana.example.com/b", True),
        ("https://grafana.example.com:8443/a", "https://grafana.example.com/b", False),
        ("https://grafana.example.com:0/a", "https://grafana.example.com/b", False),
        ("http://grafana.example.com/a", "https://grafana.example.com/a", False),
        ("https://grafana.example.com.evil.test/a", "https://grafana.example.com/", False),
    ],
)
def test_same_origin_compares_scheme_host_and_effective_port(
    left: str, right: str, expected: bool
) -> None:
    assert same_origin(left, right) is expected


@pytest.mark.parametrize("path", ["/api/users", "/login", "/plugins"])
def test_browser_info_blocks_non_ui_paths(path: str) -> None:
    with pytest.raises(ToolError):
        ui_path(path)


def test_browser_info_allows_dashboard_ui_path() -> None:
    assert ui_path("/d/dash-01/overview") == "/d/dash-01/overview"


def test_output_path_rejects_traversal(tmp_path: Path) -> None:
    with pytest.raises(ToolError):
        safe_output_path(tmp_path, "../x.png")


def test_output_path_rejects_symlinked_directory(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    screenshot_dir = tmp_path / "screenshots"
    screenshot_dir.symlink_to(target, target_is_directory=True)

    with pytest.raises(ToolError, match="Screenshot directory cannot be a symlink"):
        safe_output_path(screenshot_dir, "shot.png")


def test_range_rejects_inversion() -> None:
    with pytest.raises(ToolError):
        time_range("2025-01-02T00:00:00Z", "2025-01-01T00:00:00Z", 7)


def test_time_range_rounds_end_up_for_date_math_periods() -> None:
    from datetime import UTC, datetime

    from grafana_lite_mcp.timeparse import parse_time

    start, end = time_range("now/d", "now/d", 7)
    assert start.hour == 0 and start.minute == 0 and start.second == 0
    assert end.hour == 23 and end.minute == 59 and end.second == 59 and end.microsecond == 999999
    prev_start, prev_end = time_range("now-1d/d", "now-1d/d", 7)
    assert (prev_end - prev_start).total_seconds() > 86399
    feb_anchor = datetime(2026, 2, 10, 12, 0, 0, tzinfo=UTC)
    assert parse_time("now/M", default=feb_anchor, round_up=True) == datetime(
        2026, 2, 28, 23, 59, 59, 999999, tzinfo=UTC
    )


def test_redact_preserves_surrounding_log_text_while_redacting_embedded_urls() -> None:
    line = (
        "2026-04-19 level=error msg='upstream https://alice:s3cr3t@api.example.test:8443/hook"
        "?api_token=secret123&region=us connection reset by peer'"
    )
    redacted = redact({"line": line})["line"]
    assert "s3cr3t" not in redacted
    assert "secret123" not in redacted
    assert "https://api.example.test:8443/hook?api_token=%5BREDACTED%5D&region=us" in redacted
    assert "connection reset by peer" in redacted


def test_extra_cookies_accepts_cookie_header_and_json() -> None:
    from grafana_lite_mcp.cookies import extra_cookies

    parsed_header = extra_cookies("cf_clearance=abc=123; auth_proxy=xyz", "grafana.example.com")
    assert [(c.name, c.value) for c in parsed_header] == [
        ("cf_clearance", "abc=123"),
        ("auth_proxy", "xyz"),
    ]
    parsed_json = extra_cookies('{"proxy_cookie": "token1"}', "grafana.example.com")
    assert [(c.name, c.value) for c in parsed_json] == [("proxy_cookie", "token1")]
    with pytest.raises(ValueError, match="name=value"):
        extra_cookies("not-a-cookie-pair", "grafana.example.com")


def test_redact_preserves_telemetry_labels_and_redacts_embedded_urls() -> None:
    payload = {
        "metric": {
            "prompt_tokens": "123",
            "token_bucket": "fast",
            "secret_name": "app-cfg",
            "target": "https://user:pw@example.test/api?api_token=abc&ok=1",
        },
        "stream": {
            "secret_name": "log-cfg",
            "endpoint": "https://user:pw@logs.example.test/push?secret=xyz",
        },
        "nextPageToken": "page-2",
        "pageToken": "page-3",
        "next_page_token": "page-4",
        "api_token": "must-redact",
    }
    redacted = redact(payload)
    assert redacted["metric"]["prompt_tokens"] == "123"
    assert redacted["metric"]["token_bucket"] == "fast"
    assert redacted["metric"]["secret_name"] == "app-cfg"
    assert redacted["metric"]["target"] == "https://example.test/api?api_token=%5BREDACTED%5D&ok=1"
    assert redacted["stream"]["secret_name"] == "log-cfg"
    assert redacted["stream"]["endpoint"] == "https://logs.example.test/push?secret=%5BREDACTED%5D"
    assert redacted["nextPageToken"] == "page-2"
    assert redacted["pageToken"] == "page-3"
    assert redacted["next_page_token"] == "page-4"
    assert redacted["api_token"] == "[REDACTED]"


def test_redact_sample_pair_fast_path_preserves_values_and_redacts_urls() -> None:
    plain_pair = [1700000000, "42.5"]
    url_pair = [1700000001, "POST https://alice:pw@api.example.test/hook?token=s3cr3t 500"]
    result = redact({"values": [plain_pair, url_pair]})
    assert result["values"][0] == plain_pair
    assert result["values"][0] is plain_pair
    assert result["values"][1][0] == 1700000001
    assert "pw" not in result["values"][1][1]
    assert "s3cr3t" not in result["values"][1][1]
    assert "https://api.example.test/hook?token=%5BREDACTED%5D" in result["values"][1][1]


def test_redact_contact_point_keys_webhook_urls_and_prefixed_urls() -> None:
    payload = {
        "apiKey": "og-secret",
        "integrationKey": "pd-secret",
        "routingKey": "pd-route",
        "privateKey": "pem-secret",
        "webhookUrl": "https://hooks.example.test/abc",
        "slack": "https://hooks.slack.com/services/T000/B000/SECRET",
        "discord": "https://discord.com/api/webhooks/12345/SECRET",
        "teams": "https://acme.webhook.office.com/webhookb2/SECRET",
        "logfmt": "url=https://alice:s3cr3t@api.example.test/hook?api_token=xyz",
        "quoted": '"https://alice:s3cr3t@api.example.test/hook?token=xyz"',
    }
    redacted = redact(payload)
    for k in ("apiKey", "integrationKey", "routingKey", "privateKey", "webhookUrl"):
        assert redacted[k] == "[REDACTED]"
    assert redacted["slack"] == "https://hooks.slack.com/[REDACTED]"
    assert redacted["discord"] == "https://discord.com/[REDACTED]"
    assert redacted["teams"] == "https://acme.webhook.office.com/[REDACTED]"
    assert "s3cr3t" not in redacted["logfmt"] and "xyz" not in redacted["logfmt"]
    assert redacted["logfmt"] == "url=https://api.example.test/hook?api_token=%5BREDACTED%5D"
    assert "s3cr3t" not in redacted["quoted"] and "xyz" not in redacted["quoted"]
    assert redacted["quoted"] == '"https://api.example.test/hook?token=%5BREDACTED%5D"'


def test_output_path_rejects_dangling_symlink_and_enforces_dir_mode(tmp_path: Path) -> None:
    shot_dir = tmp_path / "shots"
    shot_dir.mkdir(mode=0o755)
    dangling = shot_dir / "shot.png"
    dangling.symlink_to(tmp_path / "does-not-exist.txt")

    with pytest.raises(ToolError, match="Screenshot target cannot be a symlink"):
        safe_output_path(shot_dir, "shot.png")
    assert (shot_dir.stat().st_mode & 0o777) == 0o700
