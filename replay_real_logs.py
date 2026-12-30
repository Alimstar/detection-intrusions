"""
Etape intermediaire avant le branchement de vraies sondes en production :
rejouer des logs AU FORMAT REEL (Suricata eve.json, syslog auth.log)
au lieu des evenements synthetiques de simulator.py.

Le point important : rules.py et alerting.py ne sont PAS modifies. Seule
la source change, via les adaptateurs. Si ce script produit les alertes
attendues, l'architecture en couches (schema.py comme contrat commun)
est validee : brancher un vrai Suricata en production consistera a
remplacer parse_eve_file() par un vrai client Kafka, rien d'autre.
"""
from __future__ import annotations

from rules import RuleEngine
from alerting import AlertDispatcher
from adapters.suricata_adapter import parse_eve_file
from adapters.syslog_adapter import parse_auth_file


def run() -> None:
    events = []
    events += parse_eve_file("sample_logs/eve_sample.jsonl")
    events += parse_auth_file("sample_logs/auth_sample.log", year=2026)
    events.sort(key=lambda e: e.timestamp)

    print(f"{len(events)} evenements charges depuis des logs au format reel "
          f"({sum(1 for e in events if e.source_type.value == 'nids')} Suricata, "
          f"{sum(1 for e in events if e.source_type.value == 'hids')} syslog)\n")

    engine = RuleEngine()
    dispatcher = AlertDispatcher()

    for event in events:
        for alert in engine.process(event):
            notification = dispatcher.dispatch(alert)
            status = "envoyee" if notification else "supprimee (cooldown)"
            print(f"[{alert.severity.value.upper():8s}] {alert.rule_name:30s} "
                  f"src={alert.source_ip:16s} -> {status}")

    print(f"\n{len(dispatcher.history)} notification(s) envoyee(s) au total.")


if __name__ == "__main__":
    run()
