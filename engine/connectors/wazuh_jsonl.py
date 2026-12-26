"""Generic connector adapter for Wazuh JSONL alert files."""

import re
from pathlib import Path
from typing import Any

from engine.collectors.wazuh_jsonl import WazuhJSONLCollector
from engine.connectors.contracts import ConnectorBatch


_CHECKPOINT_VERSION = 1
_CHECKPOINT_FIELDS = {
    "version",
    "byte_offset",
    "device_id",
    "inode",
    "content_fingerprint",
}
_FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class WazuhJSONLConnector:
    """Expose the existing Wazuh collector through the generic contract."""

    def __init__(
        self,
        jsonl_path: str | Path,
        *,
        manager_name: str | None = None,
    ) -> None:
        self.collector = WazuhJSONLCollector(
            jsonl_path,
            manager_name=manager_name,
        )

    @property
    def source_id(self) -> str:
        return self.collector.source_id

    @staticmethod
    def _restore_checkpoint(
        checkpoint_data: dict[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(checkpoint_data, dict):
            raise TypeError("Wazuh checkpoint_data must be a dictionary")

        if not checkpoint_data:
            return {
                "byte_offset": 0,
                "device_id": None,
                "inode": None,
                "content_fingerprint": None,
            }

        if set(checkpoint_data) != _CHECKPOINT_FIELDS:
            raise ValueError(
                "Wazuh checkpoint_data has missing or unexpected fields"
            )

        version = checkpoint_data["version"]
        if (
            isinstance(version, bool)
            or not isinstance(version, int)
            or version != _CHECKPOINT_VERSION
        ):
            raise ValueError("Unsupported Wazuh checkpoint version")

        byte_offset = checkpoint_data["byte_offset"]
        if (
            isinstance(byte_offset, bool)
            or not isinstance(byte_offset, int)
            or byte_offset < 0
        ):
            raise ValueError(
                "Wazuh checkpoint byte_offset must be non-negative"
            )

        restored = {"byte_offset": byte_offset}

        for field in ("device_id", "inode"):
            value = checkpoint_data[field]
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise ValueError(f"Wazuh checkpoint {field} is invalid")
            restored[field] = value

        fingerprint = checkpoint_data["content_fingerprint"]
        if fingerprint is not None and (
            not isinstance(fingerprint, str)
            or _FINGERPRINT_PATTERN.fullmatch(fingerprint) is None
        ):
            raise ValueError(
                "Wazuh checkpoint content_fingerprint must be "
                "a 64-character lowercase SHA-256 hex digest"
            )

        restored["content_fingerprint"] = fingerprint
        return restored

    def collect_with_checkpoint(
        self,
        checkpoint_data: dict[str, Any],
    ) -> ConnectorBatch:
        """Collect alerts and return the next resumable checkpoint."""
        restored = self._restore_checkpoint(checkpoint_data)
        collected = self.collector.collect_incremental(**restored)

        next_checkpoint = {
            "version": _CHECKPOINT_VERSION,
            "byte_offset": collected.next_offset,
            "device_id": collected.device_id,
            "inode": collected.inode,
            "content_fingerprint": collected.content_fingerprint,
        }

        return ConnectorBatch(
            events=collected.events,
            collected_events=collected.collected_events,
            checkpoint_data=next_checkpoint,
        )
