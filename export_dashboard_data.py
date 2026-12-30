"""
Exporte la sortie reelle du pipeline (simulateur -> moteur de regles ->
dispatcher) au format consomme par le dashboard. Contrairement a la
premiere maquette (donnees ecrites a la main dans le widget), ce fichier
reflete exactement ce que produirait le systeme si on branchait de vrais
flux a la place du simulateur : mêmes classes, meme logique de seuils et
de cooldown que rules.py / alerting.py.
"""

from __future__ import annotations
import json
from collections import defaultdict
from datetime import timedelta

from schema import Severity
from rules import RuleEngine
from alerting import AlertDispatcher, SEVERITY_RANK
from simulator import build_timeline
from pipeline import _repeat_sqli, ATTACKER_SQLI


def export() -> dict:
    timeline = build_timeline()
    base_start = timeline[0].timestamp
    timeline += _repeat_sqli(base_start, offsets_seconds=[145, 165, 195, 400])
    timeline.sort(key=lambda e: e.timestamp)

    engine = RuleEngine()
    dispatcher = AlertDispatcher()
    all_engine_alerts = []

    for event in timeline:
        for alert in engine.process(event):
            all_engine_alerts.append(alert)
            dispatcher.dispatch(alert)

    notifications = dispatcher.history  # ce qui a reellement ete envoye, apres cooldown

    # --- metriques ---
    critiques = sum(1 for n in notifications if n.alert.severity == Severity.CRITICAL)
    ip_distinctes = len({n.alert.source_ip for n in notifications})
    metrics = {
        "alertes_critiques": critiques,
        "alertes_totales": len(notifications),
        "ip_distinctes": ip_distinctes,
        "evenements_analyses": len(timeline),
    }

    # --- flux d'alertes (ce que l'analyste voit reellement, post-dedup) ---
    sev_color = {Severity.CRITICAL: "red", Severity.HIGH: "amber", Severity.MEDIUM: "gray", Severity.LOW: "gray"}
    alerts_feed = [{
        "sev": n.alert.severity.value,
        "title": ("[Escalade] " if n.is_escalation else "") + n.alert.description,
        "src": n.alert.source_ip,
        "time": n.alert.triggered_at.strftime("%H:%M:%S"),
        "color": sev_color[n.alert.severity],
    } for n in notifications]
    alerts_feed.sort(key=lambda a: a["time"])

    # --- top sources : agregation depuis les evenements bruts, pas depuis les alertes ---
    by_source = defaultdict(list)
    for e in timeline:
        by_source[e.source_ip].append(e)

    attacker_ips = {n.alert.source_ip for n in notifications}
    sources = []
    for ip in attacker_ips:
        events_for_ip = by_source[ip]
        alerts_for_ip = [a for a in all_engine_alerts if a.source_ip == ip]
        top_alert = max(alerts_for_ip, key=lambda a: SEVERITY_RANK[a.severity])
        top_rule = top_alert.rule_name
        max_sev = top_alert.severity
        sources.append({
            "ip": ip,
            "rule": top_rule,
            "attempts": len(events_for_ip),
            "max_severity": max_sev.value,
            "status": "Bloquée" if max_sev == Severity.CRITICAL else "Surveillée",
            "tone": "danger" if max_sev == Severity.CRITICAL else "warning",
        })
    sources.sort(key=lambda s: -s["attempts"])

    # --- repartition par minute pour le graphique ---
    buckets = defaultdict(lambda: {"critique": 0, "haute": 0, "moyenne_basse": 0})
    for n in notifications:
        minute = int((n.alert.triggered_at - base_start).total_seconds() // 60)
        label = f"min {minute}"
        if n.alert.severity == Severity.CRITICAL:
            buckets[label]["critique"] += 1
        elif n.alert.severity == Severity.HIGH:
            buckets[label]["haute"] += 1
        else:
            buckets[label]["moyenne_basse"] += 1

    max_minute = max(int((n.alert.triggered_at - base_start).total_seconds() // 60) for n in notifications)
    timeline_chart = []
    for m in range(max_minute + 1):
        label = f"min {m}"
        b = buckets.get(label, {"critique": 0, "haute": 0, "moyenne_basse": 0})
        timeline_chart.append({"label": label, **b})

    return {
        "metrics": metrics,
        "alerts": alerts_feed,
        "sources": sources,
        "timeline": timeline_chart,
    }


if __name__ == "__main__":
    data = export()
    with open("dashboard_data.json", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(json.dumps(data, ensure_ascii=False, indent=2))
