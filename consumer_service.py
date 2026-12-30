"""
Service consommateur Kafka.

Tourne en continu (contrairement a pipeline.py qui rejoue un scenario
fini) : consomme le topic 'security-events' et applique exactement la
meme logique de detection et d'alerting que dans le prototype en
memoire, sans aucune modification de rules.py ou alerting.py.
"""
from __future__ import annotations
import json
import os

from kafka import KafkaConsumer

from schema import SecurityEvent
from rules import RuleEngine
from alerting import AlertDispatcher

BOOTSTRAP_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = os.environ.get("KAFKA_TOPIC", "security-events")
GROUP_ID = os.environ.get("KAFKA_GROUP_ID", "ids-detection-engine")


def main() -> None:
    consumer = KafkaConsumer(
        TOPIC,
        bootstrap_servers=BOOTSTRAP_SERVERS,
        group_id=GROUP_ID,
        auto_offset_reset="earliest",
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
    )

    engine = RuleEngine()
    dispatcher = AlertDispatcher()

    print(f"En ecoute sur '{TOPIC}' ({BOOTSTRAP_SERVERS}), groupe '{GROUP_ID}'...")
    for message in consumer:
        event = SecurityEvent.from_dict(message.value)
        for alert in engine.process(event):
            notification = dispatcher.dispatch(alert)
            status = "envoyee" if notification else "supprimee (cooldown)"
            print(f"[{alert.severity.value.upper():8s}] {alert.rule_name:30s} "
                  f"src={alert.source_ip:16s} -> {status}")


if __name__ == "__main__":
    main()
