"""Shared contracts for external security-tool integrations."""

import json
from dataclasses import dataclass
from typing import Any, Protocol

from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent


@dataclass(frozen=True)
class ConnectorBatch:
    """One collected batch with evidence and resumable connector state."""

    events: list[SecurityEvent]
    collected_events: list[CollectedEvent]
    checkpoint_data: dict[str, Any]

    def __post_init__(self) -> None:
        if not isinstance(self.events, list):
            raise TypeError("events must be a list")

        if not isinstance(self.collected_events, list):
            raise TypeError("collected_events must be a list")

        if not isinstance(self.checkpoint_data, dict):
            raise TypeError("checkpoint_data must be a dictionary")

        if len(self.events) != len(self.collected_events):
            raise ValueError(
                "events and collected_events must contain the same records"
            )

        for index, (event, evidence) in enumerate(
            zip(self.events, self.collected_events)
        ):
            if not isinstance(event, SecurityEvent):
                raise TypeError(f"events[{index}] must be a SecurityEvent")

            if not isinstance(evidence, CollectedEvent):
                raise TypeError(
                    f"collected_events[{index}] must be a CollectedEvent"
                )

            if event != evidence.security_event:
                raise ValueError(
                    f"events[{index}] does not match its collected evidence"
                )

        try:
            serialized = json.dumps(
                self.checkpoint_data,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            validated_checkpoint = json.loads(serialized)
        except (TypeError, ValueError):
            raise ValueError(
                "checkpoint_data must contain only JSON-compatible values"
            ) from None

        object.__setattr__(self, "events", list(self.events))
        object.__setattr__(
            self,
            "collected_events",
            list(self.collected_events),
        )
        object.__setattr__(self, "checkpoint_data", validated_checkpoint)


class ExternalConnector(Protocol):
    """Interface implemented by checkpoint-aware external connectors."""

    @property
    def source_id(self) -> str:
        """Stable identifier for this configured connector instance."""
        ...

    def collect_with_checkpoint(
        self,
        checkpoint_data: dict[str, Any],
    ) -> ConnectorBatch:
        """Collect new records using previously committed progress."""
        ...
