"""
Tests du moteur de correlation (rules.py).

Couvre les points qui ont deja produit un bug reel pendant le
developpement : le franchissement de palier (pas de repetition tant que
la severite n'augmente pas), la purge de la fenetre glissante, et
l'independance des compteurs entre IP sources.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone

import pytest

from schema import SecurityEvent, EventCategory, EventSource, Severity
from rules import RuleEngine

T0 = datetime(2026, 1, 1, 8, 0, 0, tzinfo=timezone.utc)


def make_event(category, source_ip="41.202.219.5", offset_seconds=0, **kwargs) -> SecurityEvent:
    return SecurityEvent(
        source_ip=source_ip,
        dest_ip=kwargs.pop("dest_ip", "10.0.1.5"),
        category=category,
        source_type=kwargs.pop("source_type", EventSource.HIDS),
        timestamp=T0 + timedelta(seconds=offset_seconds),
        **kwargs,
    )


class TestBruteForceThreshold:
    def test_below_threshold_no_alert(self):
        engine = RuleEngine()
        alerts = []
        for i in range(4):
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, offset_seconds=i))
        assert alerts == []

    def test_reaches_high_at_fifth_event(self):
        engine = RuleEngine()
        alerts = []
        for i in range(5):
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, offset_seconds=i))
        assert len(alerts) == 1
        assert alerts[0].severity == Severity.HIGH
        assert alerts[0].rule_name == "brute_force_authentification"

    def test_no_duplicate_alert_within_same_tier(self):
        engine = RuleEngine()
        alerts = []
        for i in range(9):  # 5..9 restent dans le palier HIGH (< 10)
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, offset_seconds=i))
        assert len(alerts) == 1  # une seule alerte HIGH, pas une par evenement

    def test_escalates_to_critical_at_tenth_event(self):
        engine = RuleEngine()
        alerts = []
        for i in range(10):
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, offset_seconds=i))
        severities = [a.severity for a in alerts]
        assert severities == [Severity.HIGH, Severity.CRITICAL]

    def test_sliding_window_purges_old_events(self):
        """5 evenements mais espaces de 70s (> fenetre de 60s) : jamais 5 events
        simultanement dans la fenetre, donc aucune alerte ne doit se declencher."""
        engine = RuleEngine()
        alerts = []
        for i in range(5):
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, offset_seconds=i * 70))
        assert alerts == []

    def test_counters_are_independent_per_source_ip(self):
        engine = RuleEngine()
        alerts = []
        for i in range(4):
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, source_ip="1.1.1.1", offset_seconds=i))
        for i in range(4):
            alerts += engine.process(make_event(EventCategory.AUTH_FAILURE, source_ip="2.2.2.2", offset_seconds=i))
        # 4 events chacun : sous le seuil de 5, meme si le total combine est de 8
        assert alerts == []


class TestPortScanThreshold:
    def test_reaches_medium_then_high(self):
        engine = RuleEngine()
        alerts = []
        for i in range(15):
            alerts += engine.process(make_event(
                EventCategory.PORT_SCAN, source_ip="196.28.4.111",
                offset_seconds=i, dest_port=1000 + i,
            ))
        severities = [a.severity for a in alerts]
        assert severities == [Severity.MEDIUM, Severity.HIGH]


class TestImmediateSignatures:
    def test_sql_injection_triggers_every_occurrence(self):
        """Contrairement aux regles a seuil, une signature se declenche a
        chaque occurrence : c'est le moteur d'alerting (pas le moteur de
        regles) qui filtre les repetitions rapprochees."""
        engine = RuleEngine()
        alerts = []
        for i in range(3):
            alerts += engine.process(make_event(
                EventCategory.SQL_INJECTION, source_ip="154.72.16.88", offset_seconds=i * 5,
            ))
        assert len(alerts) == 3
        assert all(a.severity == Severity.CRITICAL for a in alerts)

    def test_arp_anomaly_triggers_immediately(self):
        engine = RuleEngine()
        alerts = engine.process(make_event(EventCategory.ARP_ANOMALY, source_ip="10.0.4.99"))
        assert len(alerts) == 1
        assert alerts[0].severity == Severity.HIGH


class TestOffHoursThreshold:
    def test_reaches_medium_at_third_event(self):
        engine = RuleEngine()
        alerts = []
        for i in range(3):
            alerts += engine.process(make_event(
                EventCategory.OFF_HOURS_ACCESS, source_ip="10.0.1.77", offset_seconds=i * 60,
            ))
        assert len(alerts) == 1
        assert alerts[0].severity == Severity.MEDIUM


class TestUnrelatedTraffic:
    def test_generic_traffic_never_alerts(self):
        engine = RuleEngine()
        alerts = []
        for i in range(50):
            alerts += engine.process(make_event(EventCategory.GENERIC_TRAFFIC, offset_seconds=i))
        assert alerts == []
