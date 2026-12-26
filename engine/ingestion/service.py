from copy import deepcopy
from typing import Protocol

from engine.connectors import ConnectorBatch

from engine.models.event import SecurityEvent
from engine.pipeline.processor import EventProcessor, ProcessingResult
from engine.database.repository import (
    checkpoint_snapshot,
    get_collector_checkpoint,
    save_collector_checkpoint,
    save_journal_checkpoint,
    save_generic_checkpoint,
)


class EventCollector(Protocol):
    def collect(self) -> list[SecurityEvent]:
        ...


class IngestionService:
    def __init__(self, collector: EventCollector, processor: EventProcessor):
        self.collector = collector
        self.processor = processor

    def run_once(self) -> ProcessingResult:
        """Collect and process events with atomic checkpoint advancement."""

        generic_collect = getattr(
            self.collector,
            "collect_with_checkpoint",
            None,
        )

        if generic_collect is not None:
            source_id = getattr(self.collector, "source_id", None)

            if (
                not isinstance(source_id, str)
                or not source_id.strip()
                or len(source_id) > 255
            ):
                raise ValueError(
                    "External connectors must provide a valid source_id "
                    "of at most 255 characters."
                )

            session_factory = self.processor.session_factory

            with session_factory() as session:
                checkpoint = get_collector_checkpoint(session, source_id)
                expected_checkpoint = checkpoint_snapshot(checkpoint)

            checkpoint_data = (
                deepcopy(expected_checkpoint.checkpoint_data)
                if expected_checkpoint is not None
                else {}
            )

            batch = generic_collect(checkpoint_data)

            if not isinstance(batch, ConnectorBatch):
                raise TypeError(
                    "External connectors must return a ConnectorBatch."
                )

            for index, evidence in enumerate(batch.collected_events):
                if evidence.source_id != source_id:
                    raise ValueError(
                        f"collected_events[{index}] source_id does not "
                        "match the connector source_id."
                    )

            def advance_generic_checkpoint(session):
                save_generic_checkpoint(
                    session,
                    source_id=source_id,
                    checkpoint_data=batch.checkpoint_data,
                    expected_checkpoint=expected_checkpoint,
                )

            return self.processor.process_collected(
                batch.collected_events,
                checkpoint_callback=advance_generic_checkpoint,
            )

        journal_collect = getattr(
            self.collector,
            "collect_journal_incremental",
            None,
        )

        if journal_collect is not None:
            source_id = getattr(self.collector, "source_id", None)

            if not isinstance(source_id, str) or not source_id.strip():
                raise ValueError(
                    "Incremental collectors must provide a non-empty source_id."
                )

            session_factory = self.processor.session_factory

            with session_factory() as session:
                checkpoint = get_collector_checkpoint(session, source_id)
                expected_checkpoint = checkpoint_snapshot(checkpoint)
                cursor = (
                    checkpoint.journal_cursor
                    if checkpoint is not None
                    else None
                )

            batch = journal_collect(cursor=cursor)

            collected_events = getattr(batch, "collected_events", None)

            if collected_events is not None:
                if len(collected_events) != len(batch.events):
                    raise RuntimeError(
                        "Journal batch events and collected_events must match."
                    )

                def advance_checkpoint(session):
                    save_journal_checkpoint(
                        session,
                        source_id=source_id,
                        journal_cursor=batch.next_cursor,
                        expected_checkpoint=expected_checkpoint,
                    )

                return self.processor.process_collected(
                    collected_events,
                    checkpoint_callback=advance_checkpoint,
                )

            # Compatibility for older collectors that return only SecurityEvent.
            result = self.processor.process(batch.events)

            with session_factory() as session:
                with session.begin():
                    save_journal_checkpoint(
                        session,
                        source_id=source_id,
                        journal_cursor=batch.next_cursor,
                        expected_checkpoint=expected_checkpoint,
                    )

            return result

        incremental_collect = getattr(
            self.collector,
            "collect_incremental",
            None,
        )

        # Preserve compatibility with non-incremental collectors.
        if incremental_collect is None:
            events = self.collector.collect()
            return self.processor.process(events)

        source_id = getattr(self.collector, "source_id", None)

        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError(
                "Incremental collectors must provide a non-empty source_id."
            )

        session_factory = self.processor.session_factory

        # Load the previously committed checkpoint.
        with session_factory() as session:
            checkpoint = get_collector_checkpoint(session, source_id)
            expected_checkpoint = checkpoint_snapshot(checkpoint)

            if checkpoint is None:
                byte_offset = 0
                device_id = None
                inode = None
                content_fingerprint = None
            else:
                byte_offset = checkpoint.byte_offset
                device_id = checkpoint.device_id
                inode = checkpoint.inode
                content_fingerprint = checkpoint.content_fingerprint

        batch = incremental_collect(
            byte_offset=byte_offset,
            device_id=device_id,
            inode=inode,
            content_fingerprint=content_fingerprint,
        )

        collected_events = getattr(batch, "collected_events", None)

        if collected_events is not None:
            if len(collected_events) != len(batch.events):
                raise RuntimeError(
                    "Incremental batch events and collected_events must match."
                )

            def advance_checkpoint(session):
                save_collector_checkpoint(
                    session,
                    source_id=source_id,
                    device_id=batch.device_id,
                    inode=batch.inode,
                    byte_offset=batch.next_offset,
                    content_fingerprint=batch.content_fingerprint,
                    expected_checkpoint=expected_checkpoint,
                )

            return self.processor.process_collected(
                collected_events,
                checkpoint_callback=advance_checkpoint,
            )

        # Compatibility for older incremental collectors.
        result = self.processor.process(batch.events)

        with session_factory() as session:
            with session.begin():
                save_collector_checkpoint(
                    session,
                    source_id=source_id,
                    device_id=batch.device_id,
                    inode=batch.inode,
                    byte_offset=batch.next_offset,
                    content_fingerprint=batch.content_fingerprint,
                    expected_checkpoint=expected_checkpoint,
                )

        return result
