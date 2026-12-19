from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ToolError(Exception):
    error_code: str
    message: str
    hint: str
    details: dict[str, Any] | None = None

    def response(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "error_code": self.error_code,
            "message": self.message,
            "action_required": self.hint,
        }
        if self.details:
            result["details"] = self.details
        return result
