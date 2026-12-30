"""
Producteur Kafka.

Remplace le rejeu en memoire (pipeline.py) par une vraie publication sur
un topic Kafka. C'est la premiere brique concrete de l'architecture qui
tourne reellement en dehors d'un seul process Python.

En production, ce script serait remplace par les sondes elles-memes
(Suricata/Wazuh configures pour publier directement sur Kafka, ou un
connecteur comme Filebeat) ; le format du message ne change pas
(SecurityEvent.to_dict), donc le consommateur n'a rien a savoir de la
maniere dont l'evenement a ete produit.
"""
from __future__ import annotations
import json
import os
import time

from kafka import KafkaProducer

from simulator import build_timeline

BOOTSTRAP_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = os.environ.get("KAFKA_TOPIC", "security-events")


def main() -> None:
    producer = KafkaProducer(
        bootstrap_servers=BOOTSTRAP_SERVERS,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )

    events = build_timeline()
    print(f"Publication de {len(events)} evenements sur '{TOPIC}' ({BOOTSTRAP_SERVERS})...")

    for event in events:
        producer.send(TOPIC, value=event.to_dict())
        time.sleep(0.05)  # etale l'envoi pour observer le flux cote consommateur

    producer.flush()
    print("Publication terminee.")


if __name__ == "__main__":
    main()
