"""
Tests du dispatcher d'alertes (alerting.py).

Couvre le second bug reel rencontre pendant le developpement : le calcul
du cooldown doit se baser sur l'horodatage METIER de l'alerte
(triggered_at), jamais sur l'heure reelle d'execution du test.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone

from schema import Alert, Severity
from alerting import AlertDispatcher, Channel, SEVERITY_CHANNELS

T0 = datetime(2026, 1, 1, 8, 0, 0, tzinfo=timezone.utc)


def make_alert(severity, source_ip="41.202.219.5", rule_name="brute_force_authentification", offset_seconds=0) -> Alert:
    return Alert(
        rule_name=rule_name,
        severity=severity,
        source_ip=source_ip,
        description="test",
        event_ids=["e1"],
        triggered_at=T0 + timedelta(seconds=offset_seconds),
    )


class TestFirstDispatch:
    def test_first_alert_is_sent(self):
        dispatcher = AlertDispatcher()
        notification = dispatcher.dispatch(make_alert(Severity.HIGH))
        assert notification is not None
        assert notification.is_escalation is False

    def test_channels_match_severity(self):
        dispatcher = AlertDispatcher()
        for severity, expected_channels in SEVERITY_CHANNELS.items():
            notification = dispatcher.dispatch(make_alert(severity, source_ip=f"ip-{severity.value}"))
            assert notification.channels == expected_channels


class TestCooldown:
    def test_same_severity_within_cooldown_is_suppressed(self):
        dispatcher = AlertDispatcher()
        dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=0))
        second = dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=30))  # cooldown critique = 120s
        assert second is None

    def test_after_cooldown_expires_alert_is_resent(self):
        dispatcher = AlertDispatcher()
        dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=0))
        second = dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=200))  # > 120s
        assert second is not None
        assert second.is_escalation is False  # nouvel incident, pas une escalade

    def test_severity_increase_within_cooldown_is_escalation(self):
        dispatcher = AlertDispatcher()
        dispatcher.dispatch(make_alert(Severity.HIGH, offset_seconds=0))
        second = dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=30))
        assert second is not None
        assert second.is_escalation is True

    def test_cooldown_is_independent_per_source_and_rule(self):
        dispatcher = AlertDispatcher()
        dispatcher.dispatch(make_alert(Severity.CRITICAL, source_ip="1.1.1.1", offset_seconds=0))
        other_ip = dispatcher.dispatch(make_alert(Severity.CRITICAL, source_ip="2.2.2.2", offset_seconds=1))
        other_rule = dispatcher.dispatch(make_alert(Severity.CRITICAL, source_ip="1.1.1.1", rule_name="injection_sql", offset_seconds=2))
        assert other_ip is not None
        assert other_rule is not None

    def test_uses_business_time_not_wall_clock(self):
        """Regression: le cooldown doit dependre de triggered_at (temps simule),
        pas de l'heure reelle a laquelle le test s'execute."""
        dispatcher = AlertDispatcher()
        far_future = T0 + timedelta(days=365)
        first = dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=0))
        second = dispatcher.dispatch(Alert(
            rule_name="brute_force_authentification", severity=Severity.CRITICAL,
            source_ip="41.202.219.5", description="test", event_ids=["e2"],
            triggered_at=far_future,
        ))
        assert first is not None
        assert second is not None  # hors cooldown car largement au-dela de 120s en temps simule


class TestHistoryAndExport:
    def test_history_only_contains_sent_notifications(self):
        dispatcher = AlertDispatcher()
        dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=0))
        dispatcher.dispatch(make_alert(Severity.CRITICAL, offset_seconds=10))  # supprimee
        assert len(dispatcher.history) == 1
