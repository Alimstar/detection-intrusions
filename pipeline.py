"""
Chaine complete de demonstration : evenements simules -> moteur de
correlation -> module d'alerte.

Reprend le scenario de simulator.py et ajoute des tentatives d'injection
SQL repetees depuis la meme IP pour montrer concretement la difference
entre une notification neuve, une notification supprimee (cooldown) et
une notification qui repart une fois le cooldown expire.
"""

from __future__ import annotations
from datetime import timedelta

from schema import SecurityEvent, EventCategory, EventSource
from rules import RuleEngine
from alerting import AlertDispatcher
from simulator import build_timeline, ATTACKER_SQLI


def _repeat_sqli(base_start, offsets_seconds: list[int]) -> list[SecurityEvent]:
    """L'injection SQL declenche une alerte a CHAQUE occurrence au niveau du
    moteur de regles (signature, pas de seuil). C'est donc le bon scenario
    pour observer le cooldown du dispatcher : les occurrences rapprochees
    doivent etre supprimees, celle hors cooldown (2 min) doit repartir."""
    events = []
    for offset in offsets_seconds:
        events.append(SecurityEvent(
            source_ip=ATTACKER_SQLI,
            dest_ip="10.0.2.10",
            category=EventCategory.SQL_INJECTION,
            source_type=EventSource.NIDS,
            dest_port=443,
            message="motif ' OR 1=1 -- detecte dans le corps de la requete /api/auth",
            timestamp=base_start + timedelta(seconds=offset),
        ))
    return events


def run() -> None:
    timeline = build_timeline()
    base_start = timeline[0].timestamp
    # 3 tentatives d'injection : 20s puis 50s apres la 1ere (dans le cooldown de 2 min,
    # donc supprimees), et une 4e a 260s (hors cooldown, donc renotifiee)
    timeline += _repeat_sqli(base_start, offsets_seconds=[145, 165, 195, 400])
    timeline.sort(key=lambda e: e.timestamp)

    engine = RuleEngine()
    dispatcher = AlertDispatcher()

    print(f"Rejeu de {len(timeline)} evenements a travers la chaine complete...\n")
    for event in timeline:
        for alert in engine.process(event):
            print(f"[{alert.severity.value.upper()}] {alert.rule_name} (src={alert.source_ip})")
            notification = dispatcher.dispatch(alert)
            if notification is None:
                print("  -> supprimee (cooldown actif, pas d'aggravation)")

    sent = len(dispatcher.history)
    escalations = sum(1 for n in dispatcher.history if n.is_escalation)
    print(f"\n{sent} notification(s) effectivement envoyee(s), dont {escalations} escalade(s).")

    dispatcher.export("notifications.json")


if __name__ == "__main__":
    run()
