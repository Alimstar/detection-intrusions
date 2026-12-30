"""
Moteur de correlation - phase 1 (seuils et signatures).

Correspond au composant "Moteur de correlation" de l'architecture
(section 4.2 du document technique), avant l'introduction du module ML
prevu en phase 2. Chaque regle observe une fenetre glissante d'evenements
par IP source et declenche une alerte quand un seuil est franchi, ou
immediatement pour les signatures a haute confiance (ex: injection SQL).

Principe assume et documente (comme pour NetVision) : les seuils ci-dessous
sont des valeurs de depart raisonnables, pas des valeurs calibrees sur du
trafic reel. Ils sont concus pour etre ajustes lors de la mise en
production, en fonction du taux de faux positifs observe.
"""

from __future__ import annotations
from collections import defaultdict, deque
from datetime import timedelta

from schema import SecurityEvent, EventCategory, Alert, Severity


class RuleEngine:
    def __init__(self) -> None:
        # fenetres glissantes : cle = (source_ip, categorie) -> deque d'evenements
        self._windows: dict[tuple[str, EventCategory], deque[SecurityEvent]] = defaultdict(deque)
        # anti-repetition : ne redeclenche que si le PALIER de severite augmente
        self._last_severity_rank: dict[tuple[str, str], int] = defaultdict(int)

    def process(self, event: SecurityEvent) -> list[Alert]:
        alerts: list[Alert] = []

        # signatures a declenchement immediat (une seule occurrence suffit)
        if event.category == EventCategory.SQL_INJECTION:
            alerts.append(Alert(
                rule_name="injection_sql",
                severity=Severity.CRITICAL,
                source_ip=event.source_ip,
                description=f"Tentative d'injection SQL detectee vers {event.dest_ip}",
                event_ids=[event.event_id],
                triggered_at=event.timestamp,
            ))

        if event.category == EventCategory.ARP_ANOMALY:
            alerts.append(Alert(
                rule_name="arp_spoofing_suspecte",
                severity=Severity.HIGH,
                source_ip=event.source_ip,
                description="Association IP/MAC incoherente detectee (spoofing ARP suspecte)",
                event_ids=[event.event_id],
                triggered_at=event.timestamp,
            ))

        # regles a seuil, sur fenetre glissante
        alerts += self._check_threshold(
            event, EventCategory.AUTH_FAILURE,
            window=timedelta(seconds=60),
            rule_name="brute_force_authentification",
            thresholds=[(5, Severity.HIGH), (10, Severity.CRITICAL)],
            describe=lambda ip, n: f"{n} echecs d'authentification depuis {ip} en moins de 60s",
        )

        alerts += self._check_threshold(
            event, EventCategory.PORT_SCAN,
            window=timedelta(seconds=30),
            rule_name="scan_de_ports",
            thresholds=[(8, Severity.MEDIUM), (15, Severity.HIGH)],
            describe=lambda ip, n: f"{n} ports distincts sondes depuis {ip} en moins de 30s",
        )

        alerts += self._check_threshold(
            event, EventCategory.OFF_HOURS_ACCESS,
            window=timedelta(minutes=10),
            rule_name="acces_hors_plage_horaire",
            thresholds=[(3, Severity.MEDIUM)],
            describe=lambda ip, n: f"{n} connexions hors plage horaire habituelle depuis {ip}",
        )

        return alerts

    def _check_threshold(
        self,
        event: SecurityEvent,
        category: EventCategory,
        window: timedelta,
        rule_name: str,
        thresholds: list[tuple[int, Severity]],
        describe,
    ) -> list[Alert]:
        if event.category != category:
            return []

        key = (event.source_ip, category)
        dq = self._windows[key]
        dq.append(event)

        # purge des evenements sortis de la fenetre glissante
        cutoff = event.timestamp - window
        while dq and dq[0].timestamp < cutoff:
            dq.popleft()

        count = len(dq)
        alert_key = (event.source_ip, rule_name)

        # determine le palier (rang) le plus eleve atteint par ce compte
        triggered_severity = None
        triggered_rank = 0
        for rank, (limit, severity) in enumerate(thresholds, start=1):
            if count >= limit:
                triggered_severity = severity
                triggered_rank = rank

        if triggered_severity is None:
            return []

        # ne redeclenche que si on vient de franchir un NOUVEAU palier
        if triggered_rank <= self._last_severity_rank[alert_key]:
            return []

        self._last_severity_rank[alert_key] = triggered_rank
        return [Alert(
            rule_name=rule_name,
            severity=triggered_severity,
            source_ip=event.source_ip,
            description=describe(event.source_ip, count),
            event_ids=[e.event_id for e in dq],
            triggered_at=event.timestamp,
        )]
