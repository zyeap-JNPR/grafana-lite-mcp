from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str
    domain: str
    path: str
    secure: bool
    expires: float

    def scopes_to(self, url: str) -> bool:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        domain = self.domain.lstrip(".").lower()
        if host.lower() != domain and not host.lower().endswith("." + domain):
            return False
        if not parsed.path.startswith(self.path):
            return False
        if self.secure and parsed.scheme != "https":
            return False
        return True

    def applies_to(self, url: str) -> bool:
        if not self.scopes_to(url):
            return False
        return self.expires <= 0 or self.expires > time.time()


def extract_cookies(state: dict[str, Any], grafana_url: str) -> list[Cookie]:
    result: list[Cookie] = []
    for item in state.get("cookies", []):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not isinstance(item.get("value"), str)
        ):
            continue
        cookie = Cookie(
            name=item["name"],
            value=item["value"],
            domain=str(item.get("domain", "")),
            path=str(item.get("path", "/")),
            secure=bool(item.get("secure", False)),
            expires=float(item.get("expires", -1)),
        )
        if cookie.scopes_to(grafana_url):
            result.append(cookie)
    return result


def extra_cookies(raw: str, grafana_url: str) -> list[Cookie]:
    stripped = raw.strip()
    if not stripped:
        raise ValueError("must not be empty")
    pairs: dict[str, str] = {}
    if stripped.startswith("{") or stripped.startswith("["):
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and bool(k.strip()) and isinstance(v, str) for k, v in parsed.items()
        ):
            raise ValueError("must be a JSON object of string pairs")
        pairs = parsed
    elif "=" in stripped:
        for segment in stripped.split(";"):
            item = segment.strip()
            if not item:
                continue
            if "=" not in item:
                raise ValueError("cookie header entries must use name=value")
            key, val = item.split("=", 1)
            name = key.strip()
            if not name or any(ch.isspace() for ch in name):
                raise ValueError("invalid cookie name")
            pairs[name] = val.strip()
        if not pairs:
            raise ValueError("must contain at least one cookie")
    else:
        raise ValueError("must be a JSON object or name=value; name2=value2 string")
    host = urlsplit(grafana_url).hostname or ""
    return [
        Cookie(k, v, host, "/", grafana_url.startswith("https://"), -1) for k, v in pairs.items()
    ]
