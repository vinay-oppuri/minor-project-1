from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal


EventKind = Literal["log", "metric"]


@dataclass(slots=True)
class StreamEnvelope:
    kind: EventKind
    payload: dict[str, Any]
    source: str
    received_at: datetime


class InMemoryStreamBuffer:
    """
    Lightweight in-memory stream adapter.

    Use this as the default low-latency ingestion path for API requests or
    as a local abstraction before wiring Kafka/Kinesis/PubSub consumers.
    """

    def __init__(self, max_events: int = 50_000) -> None:
        self._queue: deque[StreamEnvelope] = deque(maxlen=max_events)

    def ingest(self, kind: EventKind, payload: dict[str, Any], source: str) -> None:
        self._queue.append(
            StreamEnvelope(
                kind=kind,
                payload=payload,
                source=source,
                received_at=datetime.now(timezone.utc),
            )
        )

    def consume_batch(self, max_items: int = 5_000) -> list[StreamEnvelope]:
        items: list[StreamEnvelope] = []
        while self._queue and len(items) < max_items:
            items.append(self._queue.popleft())
        return items

    def size(self) -> int:
        return len(self._queue)
