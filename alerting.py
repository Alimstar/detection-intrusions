"""
Module d'alerte multi-canal.

Consomme les Alert produites par le moteur de correlation (rules.py) et
decide comment les notifier : quel(s) canal(aux), et surtout, si la
notification doit reellement partir. Deux mecanismes evitent de noyer
l'analyste :

1. Anti-repetition par cooldown : une meme regle sur une meme IP source
   ne renotifie pas avant la fin d'une fenetre de silence, sauf si la
   severite s'aggrave entre-temps (escalade).
2. Escalade : si une source reste active en severite critique au-dela
   du cooldown, la notification suivante est marquee comme escalade
   plutot que traitee comme un evenement neuf, pour que l'analyste
   comprenne qu'il s'agit d'un incident qui perdure.
"""

from __future__ import annotations
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum

from schema import Alert, Severity

SEVERITY_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class Channel(str, Enum):
    DASHBOARD = "dashboard"
    WEBHOOK = "webhook"
    EMAIL = "email"
    SMS = "sms"


# canaux notifies par palier de severite (cumulatif : critique part partout)
SEVERITY_CHANNELS: dict[Severity, list[Channel]] = {
    Severity.LOW: [Channel.DASHBOARD],
    Severity.MEDIUM: [Channel.DASHBOARD, Channel.WEBHOOK],
    Severity.HIGH: [Channel.DASHBOARD, Channel.WEBHOOK, Channel.EMAIL],
    Severity.CRITICAL: [Channel.DASHBOARD, Channel.WEBHOOK, Channel.EMAIL, Channel.SMS],
}

COOLDOWN_BY_SEVERITY = {
    Severity.LOW: timedelta(minutes=30),
    Severity.MEDIUM: timedelta(minutes=15),
    Severity.HIGH: timedelta(minutes=5),
    Severity.CRITICAL: timedelta(minutes=2),
}


@dataclass
class Notification:
    alert: Alert
    channels: list[Channel]
    is_escalation: bool
    sent_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "rule_name": self.alert.rule_name,
            "severity": self.alert.severity.value,
            "source_ip": self.alert.source_ip,
            "description": self.alert.description,
            "channels": [c.value for c in self.channels],
            "is_escalation": self.is_escalation,
            "sent_at": self.sent_at.isoformat(),
        }


class AlertDispatcher:
    def __init__(self) -> None:
        # dernier envoi effectif par (source_ip, rule_name) : (timestamp, rang_severite)
        self._last_sent: dict[tuple[str, str], tuple[datetime, int]] = {}
        self.history: list[Notification] = []

    def dispatch(self, alert: Alert) -> Notification | None:
        key = (alert.source_ip, alert.rule_name)
        rank = SEVERITY_RANK[alert.severity]
        now = alert.triggered_at
        previous = self._last_sent.get(key)

        is_escalation = False
        if previous is not None:
            last_time, last_rank = previous
            cooldown = COOLDOWN_BY_SEVERITY[alert.severity]
            still_cooling_down = now - last_time < cooldown
            severity_worsened = rank > last_rank
            if still_cooling_down and not severity_worsened:
                return None  # supprime : deja notifie recemment, rien de nouveau
            is_escalation = still_cooling_down and severity_worsened

        self._last_sent[key] = (now, rank)
        channels = SEVERITY_CHANNELS[alert.severity]
        notification = Notification(alert=alert, channels=channels, is_escalation=is_escalation)
        self._send(notification)
        self.history.append(notification)
        return notification

    def _send(self, notification: Notification) -> None:
        """Envoi simule : en production, chaque branche appellerait une API
        (SMTP, passerelle SMS, webhook Slack/Teams) plutot que d'imprimer."""
        tag = "[ESCALADE] " if notification.is_escalation else ""
        for channel in notification.channels:
            print(f"  -> {channel.value:10s} {tag}{notification.alert.description}")

    def export(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump([n.to_dict() for n in self.history], f, ensure_ascii=False, indent=2)
