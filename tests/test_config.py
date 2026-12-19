from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

import grafana_lite_mcp.config as config_module
from grafana_lite_mcp.config import MAX_LOOKBACK_DAYS, load_config
from grafana_lite_mcp.models import ToolError


@pytest.fixture(autouse=True)
def clear_config_cache() -> Iterator[None]:
    load_config.cache_clear()
    yield
    load_config.cache_clear()


def _set_valid_config_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFANA_URL", "https://grafana.example.com/")
    monkeypatch.setenv("GRAFANA_HTTP_TIMEOUT_SECONDS", "10")
    monkeypatch.setenv("GRAFANA_MAX_LOOKBACK_DAYS", "7")


@pytest.mark.parametrize("value", ["not-a-number", "0", "-1", "31"])
def test_load_config_rejects_invalid_timeout(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setenv("GRAFANA_HTTP_TIMEOUT_SECONDS", value)

    with pytest.raises(ToolError) as error:
        load_config()

    assert error.value.error_code == "INVALID_INPUT"


@pytest.mark.parametrize("value", ["not-a-number", "0", "-1", str(MAX_LOOKBACK_DAYS + 1)])
def test_load_config_rejects_invalid_max_lookback(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setenv("GRAFANA_MAX_LOOKBACK_DAYS", value)

    with pytest.raises(ToolError) as error:
        load_config()

    assert error.value.error_code == "INVALID_INPUT"


def test_load_config_accepts_valid_timeout_and_lookback(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setenv("GRAFANA_HTTP_TIMEOUT_SECONDS", "30")
    monkeypatch.setenv("GRAFANA_MAX_LOOKBACK_DAYS", str(MAX_LOOKBACK_DAYS))

    config = load_config()

    assert config.timeout_seconds == 30
    assert config.max_lookback_days == MAX_LOOKBACK_DAYS


@pytest.mark.parametrize(
    "url",
    [
        "https://:password@grafana.example.com/",
        "https://grafana.example.com/?token=secret",
        "https://grafana.example.com/#token",
        "https://grafana.example.com:invalid/",
    ],
)
def test_load_config_rejects_credentials_query_fragment_and_invalid_port(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setenv("GRAFANA_URL", url)

    with pytest.raises(ToolError) as error:
        load_config()

    assert error.value.error_code == "INVALID_INPUT"


def test_load_config_accepts_grafana_path_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setenv("GRAFANA_URL", "https://grafana.example.com/observability/")

    assert load_config().url == "https://grafana.example.com/observability/"


def test_load_config_finds_working_directory_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    (tmp_path / ".env").write_text("GRAFANA_URL=https://grafana.example.com/\n")

    assert load_config().url == "https://grafana.example.com/"


def test_load_config_finds_user_config_dotenv_outside_project(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    env_file = tmp_path / ".config/grafana-lite-mcp/.env"
    env_file.parent.mkdir(parents=True)
    env_file.write_text("GRAFANA_URL=https://grafana.example.com/\n")

    assert load_config().url == "https://grafana.example.com/"


def test_load_config_falls_back_to_user_config_when_cwd_dotenv_is_unrelated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    other_project = tmp_path / "other-project"
    other_project.mkdir()
    (other_project / ".env").write_text("UNRELATED_SETTING=1\n")
    monkeypatch.chdir(other_project)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    env_file = tmp_path / ".config/grafana-lite-mcp/.env"
    env_file.parent.mkdir(parents=True)
    env_file.write_text("GRAFANA_URL=https://grafana.example.com/\n")

    assert load_config().url == "https://grafana.example.com/"


def test_load_config_uses_explicit_dotenv_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    env_file = tmp_path / "project" / ".env"
    env_file.parent.mkdir()
    env_file.write_text("GRAFANA_URL=https://grafana.example.com/\n")
    monkeypatch.setenv("GRAFANA_ENV_FILE", str(env_file))

    assert load_config().url == "https://grafana.example.com/"


def test_load_config_cache_calls_dotenv_once_and_resets(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_config_environment(monkeypatch)
    calls = 0

    def fake_load_dotenv(dotenv_path: str | Path) -> bool:
        nonlocal calls
        assert dotenv_path == ".env"
        calls += 1
        return False

    monkeypatch.setattr(config_module, "find_dotenv", lambda *, usecwd: ".env")
    monkeypatch.setattr(config_module, "load_dotenv", fake_load_dotenv)

    first = load_config()
    second = load_config()

    assert first is second
    assert calls == 1
    monkeypatch.setenv("GRAFANA_HTTP_TIMEOUT_SECONDS", "20")
    assert load_config().timeout_seconds == 10

    load_config.cache_clear()
    assert load_config().timeout_seconds == 20
    assert calls == 2


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("", False), ("0", False), ("false", False), ("1", True), ("true", True)],
)
def test_load_config_parses_auto_refresh(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected: bool
) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setattr(config_module, "load_dotenv", lambda *_a, **_kw: False)
    if raw:
        monkeypatch.setenv("GRAFANA_AUTO_REFRESH", raw)
    else:
        monkeypatch.delenv("GRAFANA_AUTO_REFRESH", raising=False)
    assert load_config().auto_refresh is expected


def test_load_config_rejects_invalid_auto_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_valid_config_environment(monkeypatch)
    monkeypatch.setenv("GRAFANA_AUTO_REFRESH", "maybe")
    with pytest.raises(ToolError) as error:
        load_config()
    assert error.value.error_code == "INVALID_INPUT"
