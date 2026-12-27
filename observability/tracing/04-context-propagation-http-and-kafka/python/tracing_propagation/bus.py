"""Where order events go: an in-memory topic for tests, Kafka (confluent-kafka) for the real thing.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Record:
    topic: str
    key: bytes
    value: bytes
    headers: list[tuple[str, bytes]] = field(default_factory=list)


class InMemoryBus:
    def __init__(self) -> None:
        self.records: list[Record] = []

    def publish(self, record: Record) -> None:
        self.records.append(record)


class KafkaBus:  # exercised by the integration tests against apache/kafka
    def __init__(self, bootstrap: str) -> None:
        from confluent_kafka import Producer

        self.producer = Producer({"bootstrap.servers": bootstrap, "enable.idempotence": True})

    def publish(self, record: Record) -> None:
        errors: list = []
        self.producer.produce(record.topic, key=record.key, value=record.value, headers=record.headers,
                              on_delivery=lambda err, _msg: errors.append(err) if err else None)
        waiting = self.producer.flush(10)  # produce() only queues; the callback and this count say what arrived
        if errors or waiting:
            raise RuntimeError(f"{record.topic}: not delivered ({errors or 'no answer in 10 s'})")
