"""grafana-lite-mcp."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__: str = version("grafana-lite-mcp")
except PackageNotFoundError:
    __version__ = "0.0.0"
