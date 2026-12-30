"""
Schema d'evenement de securite.

Ce module definit le contrat de donnees commun a toute la chaine :
sondes -> bus Kafka -> moteur de correlation -> alerting -> stockage.
Chaque composant produit ou consomme des objets SecurityEvent, ce qui
permet de faire evoluer un composant sans casser les autres tant que
le schema est respecte.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import uuid


class EventSource(str, Enum):
    NIDS = "nids"          # sonde reseau (type Suricata/Zeek)
    HIDS = "hids"           # agent hote (type Wazuh)
    LOG_COLLECTOR = "log_collector"  # logs systemes/applicatifs/equipements


class EventCategory(str, Enum):
    AUTH_FAILURE = "auth_failure"
    PORT_SCAN = "port_scan"
    SQL_INJECTION = "sql_injection"
    ARP_ANOMALY = "arp_anomaly"
    DNS_ANOMALY = "dns_anomaly"
    OFF_HOURS_ACCESS = "off_hours_access"
    GENERIC_TRAFFIC = "generic_traffic"


@dataclass
class SecurityEvent:
    """Unite atomique de donnee circulant sur le bus de messages."""

    source_ip: str
    dest_ip: str
    category: EventCategory
    source_type: EventSource
    dest_port: int | None = None
    message: str = ""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "category": self.category.value,
            "source_type": self.source_type.value,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SecurityEvent":
        """Reconstruit un evenement depuis un message Kafka deserialise (JSON)."""
        return cls(
            source_ip=data["source_ip"],
            dest_ip=data["dest_ip"],
            dest_port=data.get("dest_port"),
            category=EventCategory(data["category"]),
            source_type=EventSource(data["source_type"]),
            message=data.get("message", ""),
            event_id=data.get("event_id", str(uuid.uuid4())),
            timestamp=datetime.fromisoformat(data["timestamp"]),
        )


class Severity(str, Enum):
    LOW = "basse"
    MEDIUM = "moyenne"
    HIGH = "haute"
    CRITICAL = "critique"


@dataclass
class Alert:
    """Sortie du moteur de correlation : une alerte pretes pour le module d'alerting."""

    rule_name: str
    severity: Severity
    source_ip: str
    description: str
    event_ids: list[str]
    triggered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    engine: str = "regles"  # "regles" (seuils/signatures, phase 1) ou "ml_isolation_forest" (phase 2)

    def to_dict(self) -> dict:
        return {
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "description": self.description,
            "event_count": len(self.event_ids),
            "triggered_at": self.triggered_at.isoformat(),
            "engine": self.engine,
        }
