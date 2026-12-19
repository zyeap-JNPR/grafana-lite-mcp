from __future__ import annotations

from grafana_lite_mcp.server import _contact_point_metadata


def test_contact_point_metadata_omits_settings() -> None:
    result = _contact_point_metadata(
        [
            {
                "uid": "receiver",
                "name": "Pager",
                "type": "webhook",
                "settings": {"url": "https://example.test/hook?credential=private"},
                "disableResolveMessage": False,
            }
        ]
    )
    assert result == [
        {
            "uid": "receiver",
            "name": "Pager",
            "type": "webhook",
            "disableResolveMessage": False,
        }
    ]
