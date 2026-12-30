"""
Simulateur d'evenements de securite.

Comme pour NetVision, ce module genere des donnees synthetiques
(random) a des fins de demonstration et de test du moteur de regles :
il ne s'agit pas de trafic reel capture par des sondes. C'est
explicitement une brique de test, destinee a etre remplacee par de
vrais flux (Kafka alimente par Suricata/Zeek/Wazuh) en production.

Le scenario melange du trafic normal (bruit de fond) et quatre
scenarios d'attaque injectes a des instants precis, pour verifier que
chaque regle du moteur se declenche comme prevu.
"""

from __future__ import annotations
import json
import random
from datetime import datetime, timedelta, timezone

from schema import SecurityEvent, EventCategory, EventSource
from rules import RuleEngine

random.seed(42)  # reproductibilite du scenario de demonstration

NORMAL_IPS = [f"10.0.{i}.{j}" for i in range(1, 4) for j in (10, 22, 33, 44)]
ATTACKER_BRUTE_FORCE = "41.202.219.5"
ATTACKER_SCAN = "196.28.4.111"
ATTACKER_SQLI = "154.72.16.88"
ATTACKER_ARP = "10.0.4.99"
INTERNAL_OFFHOURS = "10.0.1.77"


def _background_noise(start: datetime, n: int) -> list[SecurityEvent]:
    """Trafic normal, sans incidence sur les regles de detection."""
    events = []
    for _ in range(n):
        t = start + timedelta(seconds=random.uniform(0, 300))
        events.append(SecurityEvent(
            source_ip=random.choice(NORMAL_IPS),
            dest_ip=random.choice(NORMAL_IPS),
            category=EventCategory.GENERIC_TRAFFIC,
            source_type=EventSource.LOG_COLLECTOR,
            dest_port=random.choice([80, 443, 22, 3306]),
            message="trafic applicatif normal",
            timestamp=t,
        ))
    return events


def _brute_force_scenario(start: datetime) -> list[SecurityEvent]:
    """12 echecs d'authentification en 40 secondes depuis une meme IP."""
    events = []
    for i in range(12):
        t = start + timedelta(seconds=i * 3.5)
        events.append(SecurityEvent(
            source_ip=ATTACKER_BRUTE_FORCE,
            dest_ip="10.0.1.5",
            category=EventCategory.AUTH_FAILURE,
            source_type=EventSource.HIDS,
            dest_port=22,
            message="echec d'authentification SSH",
            timestamp=t,
        ))
    return events


def _port_scan_scenario(start: datetime) -> list[SecurityEvent]:
    """Sondage de 18 ports distincts en moins de 30 secondes."""
    events = []
    ports = random.sample(range(20, 9000), 18)
    for i, port in enumerate(ports):
        t = start + timedelta(seconds=i * 1.4)
        events.append(SecurityEvent(
            source_ip=ATTACKER_SCAN,
            dest_ip="10.0.1.5",
            category=EventCategory.PORT_SCAN,
            source_type=EventSource.NIDS,
            dest_port=port,
            message=f"paquet SYN vers le port {port}",
            timestamp=t,
        ))
    return events


def _sqli_scenario(start: datetime) -> list[SecurityEvent]:
    return [SecurityEvent(
        source_ip=ATTACKER_SQLI,
        dest_ip="10.0.2.10",
        category=EventCategory.SQL_INJECTION,
        source_type=EventSource.NIDS,
        dest_port=443,
        message="motif ' OR 1=1 -- detecte dans le corps de la requete /api/auth",
        timestamp=start,
    )]


def _arp_scenario(start: datetime) -> list[SecurityEvent]:
    return [SecurityEvent(
        source_ip=ATTACKER_ARP,
        dest_ip="10.0.4.1",
        category=EventCategory.ARP_ANOMALY,
        source_type=EventSource.NIDS,
        message="deux adresses MAC differentes annoncees pour la meme IP en 5s",
        timestamp=start,
    )]


def _offhours_scenario(start: datetime) -> list[SecurityEvent]:
    events = []
    for i in range(4):
        t = start + timedelta(minutes=i * 2)
        events.append(SecurityEvent(
            source_ip=INTERNAL_OFFHOURS,
            dest_ip="10.0.1.5",
            category=EventCategory.OFF_HOURS_ACCESS,
            source_type=EventSource.HIDS,
            dest_port=3389,
            message="connexion a 02h47, hors plage horaire habituelle",
            timestamp=t,
        ))
    return events


def build_timeline() -> list[SecurityEvent]:
    base = datetime.now(timezone.utc)
    events: list[SecurityEvent] = []
    events += _background_noise(base, 40)
    events += _brute_force_scenario(base + timedelta(seconds=30))
    events += _port_scan_scenario(base + timedelta(seconds=90))
    events += _sqli_scenario(base + timedelta(seconds=140))
    events += _arp_scenario(base + timedelta(seconds=160))
    events += _offhours_scenario(base + timedelta(seconds=180))
    events.sort(key=lambda e: e.timestamp)
    return events


def run() -> None:
    engine = RuleEngine()
    timeline = build_timeline()
    all_alerts = []

    print(f"Rejeu de {len(timeline)} evenements simules...\n")
    for event in timeline:
        for alert in engine.process(event):
            all_alerts.append(alert)
            print(f"[{alert.severity.value.upper():8s}] {alert.rule_name:30s} "
                  f"src={alert.source_ip:16s} {alert.description}")

    print(f"\n{len(all_alerts)} alerte(s) generee(s) sur {len(timeline)} evenements.")

    with open("events.json", "w", encoding="utf-8") as f:
        json.dump([e.to_dict() for e in timeline], f, ensure_ascii=False, indent=2)
    with open("alerts.json", "w", encoding="utf-8") as f:
        json.dump([a.to_dict() for a in all_alerts], f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    run()
