"""
Adaptateur syslog (auth.log SSH) -> SecurityEvent.

Meme principe que suricata_adapter.py : seul le parsing change, le
moteur de regles en aval reste identique. L'annee n'est pas presente
dans le format syslog classique ; on l'injecte au chargement (parametre
`year`), comme le ferait un vrai pipeline de collecte (Vector/Filebeat)
en s'appuyant sur la date de reception si l'annee est ambigue.
"""
from __future__ import annotations
import re
from datetime import datetime, timezone

from schema import SecurityEvent, EventCategory, EventSource

_FAILED_PASSWORD_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for (invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)"
)


def parse_auth_line(line: str, year: int, dest_ip: str = "10.0.1.5") -> SecurityEvent | None:
    """Retourne None pour les lignes non pertinentes (connexions reussies,
    autres services...), filtrees en amont comme le ferait un vrai pipeline."""
    match = _FAILED_PASSWORD_RE.match(line.strip())
    if match is None:
        return None

    ts = datetime.strptime(
        f"{year} {match['month']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
    ).replace(tzinfo=timezone.utc)
    return SecurityEvent(
        source_ip=match["ip"],
        dest_ip=dest_ip,
        dest_port=22,
        category=EventCategory.AUTH_FAILURE,
        source_type=EventSource.HIDS,
        message=f"echec d'authentification SSH pour l'utilisateur '{match['user']}'",
        timestamp=ts,
    )


def parse_auth_file(path: str, year: int) -> list[SecurityEvent]:
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            event = parse_auth_line(line, year=year)
            if event is not None:
                events.append(event)
    return events
