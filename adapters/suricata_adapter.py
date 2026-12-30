"""
Adaptateur Suricata eve.json -> SecurityEvent.

C'est la piece qui manquait pour brancher un vrai flux : le moteur de
regles (rules.py) n'a jamais connaissance du format source, seulement
du schema commun (schema.py). Remplacer le simulateur par un vrai
capteur revient donc a ecrire un adaptateur comme celui-ci, pas a
toucher au moteur de detection.

Limite assumee : la correspondance signature -> categorie est une regle
de mots-cles simple. En production, cette table serait alimentee par le
mapping officiel Suricata (signature_id / category) plutot que par une
recherche de sous-chaine.
"""
from __future__ import annotations
import json
from datetime import datetime

from schema import SecurityEvent, EventCategory, EventSource

# mots-cles recherches dans alert.signature, dans l'ordre de priorite
_SIGNATURE_KEYWORDS: list[tuple[str, EventCategory]] = [
    ("SQL Injection", EventCategory.SQL_INJECTION),
    ("ARP", EventCategory.ARP_ANOMALY),
    ("ARP_SPOOF", EventCategory.ARP_ANOMALY),
    ("SCAN", EventCategory.PORT_SCAN),
    ("Nmap", EventCategory.PORT_SCAN),
]


def _map_category(signature: str) -> EventCategory:
    for keyword, category in _SIGNATURE_KEYWORDS:
        if keyword.lower() in signature.lower():
            return category
    return EventCategory.GENERIC_TRAFFIC


def parse_eve_line(line: str) -> SecurityEvent | None:
    """Retourne None pour les lignes non pertinentes (event_type != alert),
    exactement comme le ferait un filtre en amont du bus Kafka en production."""
    line = line.strip()
    if not line:
        return None

    record = json.loads(line)
    if record.get("event_type") != "alert":
        return None

    alert = record.get("alert", {})
    signature = alert.get("signature", "")

    return SecurityEvent(
        source_ip=record["src_ip"],
        dest_ip=record["dest_ip"],
        dest_port=record.get("dest_port"),
        category=_map_category(signature),
        source_type=EventSource.NIDS,
        message=signature,
        timestamp=datetime.fromisoformat(record["timestamp"]),
    )


def parse_eve_file(path: str) -> list[SecurityEvent]:
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            event = parse_eve_line(line)
            if event is not None:
                events.append(event)
    return events
