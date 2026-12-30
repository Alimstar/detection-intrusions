"""
Extraction de caracteristiques pour le module ML (phase 2).

Le detecteur ne travaille pas evenement par evenement comme rules.py,
mais sur des FENETRES tumbling de WINDOW_SECONDS par IP source : le
comportement (volume, diversite de ports, melange de categories) est
plus informatif agrege que evenement par evenement.

Limite assumee : une fenetre tumbling (non glissante) peut occasionnellement
couper une salve d'attaque a cheval sur deux fenetres et diluer le signal.
Une fenetre glissante serait plus precise mais plus couteuse ; c'est un
choix raisonnable pour ce prototype, a revisiter si le taux de faux
negatifs observe en production le justifie.
"""
from __future__ import annotations
from collections import Counter

from schema import SecurityEvent, EventCategory

WINDOW_SECONDS = 60

FEATURE_NAMES = [
    "n_events",
    "n_categories_distinct",
    "n_dest_ports_distinct",
    "n_auth_failure",
    "n_port_scan",
    "n_sql_injection",
    "n_arp_anomaly",
    "n_off_hours",
    "n_generic_traffic",
    "port_diversity_ratio",   # ports distincts / evenements : varie deja en trafic normal, contrairement a has_signature_category (voir note plus bas)
]


def extract_features(events: list[SecurityEvent]) -> dict[str, float]:
    """Un evenement -> compte par categorie sur la fenetre. L'ordre des cles
    suit toujours FEATURE_NAMES, pour rester coherent entre entrainement et
    scoring (c'est le contrat que doivent respecter train_baseline.py et
    anomaly_detector.py).

    Note d'experience (verifiee empiriquement, pas juste supposee) : une
    caracteristique binaire "categorie signature presente" a ete testee et
    retiree. Isolation Forest construit ses coupures en choisissant un seuil
    aleatoire ENTRE le min et le max observes en entrainement pour chaque
    caracteristique ; si cette caracteristique vaut 0 pour 100% du trafic
    normal, min = max = 0, et le modele n'apprend jamais a couper sur cette
    dimension. Un point de test qui vaut 1 sur cette meme dimension obtient
    alors un score strictement identique a un point qui vaut 0 (verifie sur
    un cas isole). Consequence concrete : Isolation Forest ne peut pas
    servir a detecter une categorie d'evenement entierement absente de
    l'entrainement - c'est le role du moteur de regles (signatures connues),
    pas du modele ML (anomalies volumetriques/statistiques)."""
    cats = Counter(e.category for e in events)
    ports = {e.dest_port for e in events if e.dest_port is not None}
    n_events = len(events)
    return {
        "n_events": n_events,
        "n_categories_distinct": len(cats),
        "n_dest_ports_distinct": len(ports),
        "n_auth_failure": cats.get(EventCategory.AUTH_FAILURE, 0),
        "n_port_scan": cats.get(EventCategory.PORT_SCAN, 0),
        "n_sql_injection": cats.get(EventCategory.SQL_INJECTION, 0),
        "n_arp_anomaly": cats.get(EventCategory.ARP_ANOMALY, 0),
        "n_off_hours": cats.get(EventCategory.OFF_HOURS_ACCESS, 0),
        "n_generic_traffic": cats.get(EventCategory.GENERIC_TRAFFIC, 0),
        "port_diversity_ratio": len(ports) / n_events if n_events else 0.0,
    }


def window_index(event: SecurityEvent) -> int:
    return int(event.timestamp.timestamp() // WINDOW_SECONDS)
