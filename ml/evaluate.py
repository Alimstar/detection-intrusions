"""
Evaluation du detecteur ML sur deux scenarios distincts.

1. Le scenario de simulator.py (attaques a signature connue). Objectif :
   verifier que le detecteur ne se declenche pas n'importe comment sur des
   attaques deja couvertes par les regles - mais SANS attendre qu'il les
   retrouve toutes, puisqu'on a verifie experimentalement qu'Isolation
   Forest ne peut pas apprendre a partir d'une categorie d'evenement
   totalement absente de son entrainement (voir ml/features.py).

2. Un scenario d'anomalie VOLUMETRIQUE PURE, sans aucune signature connue :
   une IP interne qui emet soudainement un volume de trafic bien au-dela
   de la plage normale, mais avec des categories parfaitement banales
   (GENERIC_TRAFFIC). C'est le cas d'usage ou le module ML apporte une
   valeur que rules.py n'a pas : aucune regle de seuil n'existe pour ce
   genre de derive, et pour cause, elle n'est pas identifiable par
   signature - seulement par ecart statistique au comportement habituel.
"""
from __future__ import annotations
import random
from datetime import timedelta

from schema import SecurityEvent, EventCategory, EventSource
from ml.anomaly_detector import MLAnomalyEngine
from ml.features import WINDOW_SECONDS
from simulator import (
    build_timeline, NORMAL_IPS, ATTACKER_BRUTE_FORCE, ATTACKER_SCAN,
    ATTACKER_SQLI, ATTACKER_ARP, INTERNAL_OFFHOURS,
)

ATTACKER_IPS = {ATTACKER_BRUTE_FORCE, ATTACKER_SCAN, ATTACKER_SQLI, ATTACKER_ARP, INTERNAL_OFFHOURS}
EXFILTRATION_IP = "10.0.2.14"  # une IP interne normale, dans NORMAL_IPS


def _run(timeline, label: str) -> tuple[list, set[str]]:
    engine = MLAnomalyEngine()
    all_alerts, flagged = [], set()
    for event in timeline:
        for alert in engine.process(event):
            all_alerts.append(alert)
            flagged.add(alert.source_ip)
    for alert in engine.flush():
        all_alerts.append(alert)
        flagged.add(alert.source_ip)

    print(f"\n=== {label} ===")
    print(f"{len(all_alerts)} alerte(s) ML sur {len(timeline)} evenements, {len(flagged)} IP distincte(s) signalee(s)")
    for alert in all_alerts:
        print(f"  [{alert.severity.value.upper():8s}] {alert.source_ip:16s} {alert.description}")
    return all_alerts, flagged


def _volumetric_scenario():
    """10x plus d'evenements que la charge normale la plus haute (12), tous
    en trafic generique banal : aucune signature, uniquement un ecart de
    volume. C'est le test que rules.py, par construction, ne peut pas
    passer (il n'a pas de regle de seuil sur le volume de trafic generique)."""
    timeline = build_timeline()  # sert de bruit de fond realiste
    base = timeline[0].timestamp
    events = list(timeline)
    for i in range(120):
        t = base + timedelta(seconds=200 + i * 0.4)  # 120 evenements en 48s, dans une seule fenetre de 60s
        events.append(SecurityEvent(
            source_ip=EXFILTRATION_IP,
            dest_ip=random.choice(NORMAL_IPS),
            category=EventCategory.GENERIC_TRAFFIC,
            source_type=EventSource.LOG_COLLECTOR,
            dest_port=443,
            message="trafic sortant volumineux et inhabituel",
            timestamp=t,
        ))
    events.sort(key=lambda e: e.timestamp)
    return events


def main() -> None:
    timeline = build_timeline()
    _, flagged_known = _run(timeline, "Scenario 1 : attaques a signature connue (deja couvertes par rules.py)")

    true_positives = flagged_known & ATTACKER_IPS
    false_positives = flagged_known & set(NORMAL_IPS)
    print(f"\nSur ce scenario : {len(true_positives)}/{len(ATTACKER_IPS)} attaques a signature retrouvees, "
          f"{len(false_positives)} faux positif(s) sur trafic normal.")
    print("Rappel attendu FAIBLE ici (voir ml/features.py) : ce n'est pas le role de ce module.")

    volumetric_timeline = _volumetric_scenario()
    _, flagged_volumetric = _run(volumetric_timeline, "Scenario 2 : anomalie volumetrique pure (sans signature, invisible pour rules.py)")

    detected = EXFILTRATION_IP in flagged_volumetric
    false_positives_2 = flagged_volumetric - {EXFILTRATION_IP} - ATTACKER_IPS
    print(f"\nAnomalie volumetrique detectee : {detected}")
    print(f"Faux positifs sur ce scenario (hors attaques deja connues) : {sorted(false_positives_2)}")


if __name__ == "__main__":
    main()

