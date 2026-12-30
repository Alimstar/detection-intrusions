"""
Moteur de detection d'anomalies comportementales (phase 2, ML).

Meme interface que rules.py (process(event) -> list[Alert]) pour se
brancher au meme endroit dans le pipeline, mais logique radicalement
differente : au lieu de regles ecrites a la main, un modele Isolation
Forest entraine sur du trafic normal (train_baseline.py) juge chaque
fenetre de comportement.

Toute alerte produite ici porte engine="ml_isolation_forest" (voir
schema.Alert) : jamais confondue avec une detection par regle, jamais
presentee comme plus fiable qu'elle ne l'est.
"""
from __future__ import annotations
from dataclasses import dataclass, field

import joblib

from schema import SecurityEvent, Alert, Severity
from ml.features import extract_features, FEATURE_NAMES, WINDOW_SECONDS, window_index


@dataclass
class _WindowAccumulator:
    events: list[SecurityEvent] = field(default_factory=list)


class MLAnomalyEngine:
    def __init__(self, model_path: str = "ml/model.joblib") -> None:
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.feature_names = bundle["feature_names"]
        self.threshold = bundle["threshold"]
        self.window_seconds = bundle.get("window_seconds", WINDOW_SECONDS)
        self._windows: dict[tuple[str, int], _WindowAccumulator] = {}

    def process(self, event: SecurityEvent) -> list[Alert]:
        """Fenetres tumbling (non glissantes) : quand un evenement arrive
        dans une nouvelle fenetre pour une IP, les fenetres precedentes de
        cette IP sont considerees closes et notees."""
        idx = window_index(event)
        key = (event.source_ip, idx)

        alerts: list[Alert] = []
        stale = [k for k in self._windows if k[0] == event.source_ip and k[1] < idx]
        for k in stale:
            alerts += self._finalize(k)

        self._windows.setdefault(key, _WindowAccumulator()).events.append(event)
        return alerts

    def flush(self) -> list[Alert]:
        """A appeler en fin de flux pour noter les fenetres encore ouvertes
        (sinon la toute derniere fenetre de chaque IP ne serait jamais evaluee)."""
        alerts: list[Alert] = []
        for k in list(self._windows.keys()):
            alerts += self._finalize(k)
        return alerts

    def _finalize(self, key: tuple[str, int]) -> list[Alert]:
        acc = self._windows.pop(key)
        source_ip, _ = key
        features = extract_features(acc.events)
        X = [[features[name] for name in self.feature_names]]

        score = float(self.model.decision_function(X)[0])  # plus haut = plus normal
        is_anomaly = bool(self.model.predict(X)[0] == -1)

        if not is_anomaly or score > self.threshold:
            return []

        # marge en dessous du seuil : plus le score est loin du seuil, plus
        # la severite est elevee (heuristique simple, a ajuster avec du recul)
        severity = Severity.HIGH if score < self.threshold - 0.03 else Severity.MEDIUM

        return [Alert(
            rule_name="anomalie_comportementale_ml",
            severity=severity,
            source_ip=source_ip,
            description=(f"Comportement anormal detecte par le modele ML "
                         f"(score={score:.4f}, seuil={self.threshold:.4f}), "
                         f"{len(acc.events)} evenement(s) sur {self.window_seconds}s"),
            event_ids=[e.event_id for e in acc.events],
            triggered_at=acc.events[-1].timestamp,
            engine="ml_isolation_forest",
        )]
