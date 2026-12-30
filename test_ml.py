"""
Tests du module ML (phase 2).

Deux tests de regression pour figer des constats etablis empiriquement
pendant le developpement (pas de suppositions) :

1. Isolation Forest ne peut pas apprendre a partir d'une caracteristique
   a variance nulle en entrainement - verifie ici en isolant le
   phenomene, independamment du reste du pipeline.
2. Le detecteur ML detecte reellement une anomalie volumetrique sans
   aucune signature connue - le cas d'usage pour lequel ce module a
   ete concu.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone

import numpy as np
from sklearn.ensemble import IsolationForest

from schema import SecurityEvent, EventCategory, EventSource
from ml.anomaly_detector import MLAnomalyEngine
from ml.features import extract_features, WINDOW_SECONDS

T0 = datetime(2026, 1, 1, 8, 0, 0, tzinfo=timezone.utc)


def make_event(category, source_ip, offset_seconds=0, dest_port=443) -> SecurityEvent:
    return SecurityEvent(
        source_ip=source_ip, dest_ip="10.0.1.5", category=category,
        source_type=EventSource.LOG_COLLECTOR, dest_port=dest_port,
        timestamp=T0 + timedelta(seconds=offset_seconds),
    )


class TestFeatureExtraction:
    def test_window_with_no_events_has_zero_counts(self):
        feats = extract_features([])
        assert feats["n_events"] == 0
        assert feats["port_diversity_ratio"] == 0.0

    def test_port_diversity_ratio_reflects_distinct_ports(self):
        events = [make_event(EventCategory.PORT_SCAN, "1.2.3.4", dest_port=p) for p in [80, 443, 22]]
        feats = extract_features(events)
        assert feats["port_diversity_ratio"] == 1.0  # 3 ports distincts / 3 evenements


class TestIsolationForestZeroVarianceLimitation:
    def test_constant_training_feature_gives_identical_scores(self):
        """Regression : verifie que le constat documente dans ml/features.py
        est reel, pas suppose. Isole le phenomene sans dependre du modele
        entraine (qui pourrait changer)."""
        X_train = np.zeros((300, 1))
        model = IsolationForest(n_estimators=100, contamination=0.02, random_state=1).fit(X_train)
        score_seen = model.decision_function([[0]])[0]
        score_never_seen = model.decision_function([[1]])[0]
        assert score_seen == score_never_seen


class TestMLAnomalyEngineOnVolumetricAnomaly:
    def test_high_volume_generic_traffic_is_flagged(self):
        """Le cas d'usage vise par ce module : aucune signature, uniquement
        un volume tres au-dela de ce que le modele a vu en entrainement
        (max 12 evenements/fenetre, voir ml/train_baseline.py)."""
        engine = MLAnomalyEngine()
        alerts = []
        for i in range(150):
            alerts += engine.process(make_event(
                EventCategory.GENERIC_TRAFFIC, "10.0.2.14", offset_seconds=i * 0.3,
            ))
        alerts += engine.flush()
        assert len(alerts) >= 1
        assert alerts[0].engine == "ml_isolation_forest"
        assert alerts[0].source_ip == "10.0.2.14"

    def test_normal_volume_traffic_is_not_flagged(self):
        engine = MLAnomalyEngine()
        alerts = []
        for i in range(5):  # dans la plage normale (1-12 evenements/fenetre)
            alerts += engine.process(make_event(
                EventCategory.GENERIC_TRAFFIC, "10.0.5.5", offset_seconds=i * 10,
            ))
        alerts += engine.flush()
        assert alerts == []

    def test_alerts_are_tagged_with_ml_engine_not_confused_with_rules(self):
        engine = MLAnomalyEngine()
        alerts = []
        for i in range(150):
            alerts += engine.process(make_event(
                EventCategory.GENERIC_TRAFFIC, "10.0.2.14", offset_seconds=i * 0.3,
            ))
        alerts += engine.flush()
        assert all(a.engine == "ml_isolation_forest" for a in alerts)
