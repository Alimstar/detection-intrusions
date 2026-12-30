"""
Entrainement du modele de detection d'anomalies (Isolation Forest).

Point important, deja souligne dans le document d'architecture : ce
modele a besoin d'une base de trafic NORMAL pour apprendre ce qu'est un
comportement habituel, avant de pouvoir reperer un ecart. Contrairement
au moteur de regles (rules.py), il ne connait aucune signature d'attaque
: il apprend uniquement "a quoi ressemble le calme plat", et signale ce
qui s'en eloigne statistiquement.

Comme pour le reste du prototype, la base d'entrainement est generee
(pas de vrai trafic disponible a ce stade) - mais explicitement
composee UNIQUEMENT de trafic normal, sans aucun scenario d'attaque.
C'est cette discipline (ne jamais entrainer sur des donnees
etiquetees a la main comme "normal" alors qu'elles contiennent des
attaques) qui garantit que le modele n'apprend pas a considerer les
attaques comme normales.
"""
from __future__ import annotations
import random
from datetime import datetime, timedelta, timezone

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from schema import SecurityEvent, EventCategory, EventSource
from ml.features import extract_features, FEATURE_NAMES, WINDOW_SECONDS

random.seed(7)  # reproductibilite du jeu d'entrainement


def _generate_normal_traffic(n_windows: int = 800) -> list[SecurityEvent]:
    """Trafic purement normal : volume variable, quelques echecs
    d'authentification ISOLES (un utilisateur qui se trompe une fois),
    jamais de salve, jamais de scan, jamais de signature connue."""
    events = []
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ips = [f"10.0.{i}.{j}" for i in range(1, 6) for j in range(1, 20)]

    for w in range(n_windows):
        window_start = base + timedelta(seconds=w * WINDOW_SECONDS)
        source_ip = random.choice(ips)
        n_events = random.randint(1, 12)  # charge variable, journee normale
        for _ in range(n_events):
            t = window_start + timedelta(seconds=random.uniform(0, WINDOW_SECONDS))
            category = EventCategory.AUTH_FAILURE if random.random() < 0.03 else EventCategory.GENERIC_TRAFFIC
            events.append(SecurityEvent(
                source_ip=source_ip,
                dest_ip=random.choice(ips),
                category=category,
                source_type=EventSource.LOG_COLLECTOR,
                dest_port=random.choice([80, 443, 22, 3306, 8080]),
                timestamp=t,
            ))
    return events


def _build_feature_matrix(events: list[SecurityEvent]) -> np.ndarray:
    buckets: dict[tuple[str, int], list[SecurityEvent]] = {}
    for e in events:
        key = (e.source_ip, int(e.timestamp.timestamp() // WINDOW_SECONDS))
        buckets.setdefault(key, []).append(e)

    rows = [[extract_features(evs)[name] for name in FEATURE_NAMES] for evs in buckets.values()]
    return np.array(rows, dtype=float)


def main() -> None:
    events = _generate_normal_traffic()
    X = _build_feature_matrix(events)
    print(f"Jeu d'entrainement : {X.shape[0]} fenetres de {WINDOW_SECONDS}s, {X.shape[1]} caracteristiques")

    model = IsolationForest(n_estimators=200, contamination=0.02, random_state=7)
    model.fit(X)

    scores = model.decision_function(X)
    # seuil de decision : 2e percentile des scores observes sur du trafic
    # normal, avec une marge de securite implicite. Objectif assume : plutot
    # limiter les faux positifs sur du trafic normal au prix de rater des
    # attaques tres discretes (a ajuster une fois du vrai trafic disponible).
    threshold = float(np.percentile(scores, 2))

    print(f"Score moyen (trafic normal) : {scores.mean():.4f}")
    print(f"Seuil de decision retenu   : {threshold:.4f}")

    joblib.dump(
        {"model": model, "feature_names": FEATURE_NAMES, "threshold": threshold, "window_seconds": WINDOW_SECONDS},
        "ml/model.joblib",
    )
    print("Modele sauvegarde dans ml/model.joblib")


if __name__ == "__main__":
    main()
