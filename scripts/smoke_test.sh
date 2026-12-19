#!/usr/bin/env bash
set -euo pipefail
if [[ "${GRAFANA_LITE_ALLOW_LIVE_SMOKE:-}" != "1" ]]; then
  echo "Refusing live request. Set GRAFANA_LITE_ALLOW_LIVE_SMOKE=1 explicitly." >&2
  exit 2
fi
uv run grafana-lite-mcp auth status --verify
