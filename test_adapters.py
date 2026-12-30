from __future__ import annotations

from schema import EventCategory, EventSource
from adapters.suricata_adapter import parse_eve_line
from adapters.syslog_adapter import parse_auth_line


class TestSuricataAdapter:
    def test_sql_injection_signature_is_mapped(self):
        line = ('{"timestamp": "2026-07-12T08:14:07.775000+0000", "event_type": "alert", '
                '"src_ip": "154.72.16.88", "dest_ip": "10.0.2.10", "dest_port": 443, '
                '"alert": {"signature": "ET WEB_SPECIFIC_APPS SQL Injection Attempt in URI"}}')
        event = parse_eve_line(line)
        assert event is not None
        assert event.category == EventCategory.SQL_INJECTION
        assert event.source_type == EventSource.NIDS
        assert event.source_ip == "154.72.16.88"

    def test_scan_signature_is_mapped(self):
        line = ('{"timestamp": "2026-07-12T08:14:02.101000+0000", "event_type": "alert", '
                '"src_ip": "196.28.4.111", "dest_ip": "10.0.1.5", "dest_port": 3306, '
                '"alert": {"signature": "ET SCAN Suspicious inbound traffic"}}')
        event = parse_eve_line(line)
        assert event.category == EventCategory.PORT_SCAN

    def test_non_alert_events_are_ignored(self):
        line = ('{"timestamp": "2026-07-12T08:14:05.002000+0000", "event_type": "flow", '
                '"src_ip": "10.0.2.14", "dest_ip": "10.0.1.5", "dest_port": 443}')
        assert parse_eve_line(line) is None

    def test_unrecognized_signature_falls_back_to_generic(self):
        line = ('{"timestamp": "2026-07-12T08:14:05.002000+0000", "event_type": "alert", '
                '"src_ip": "10.0.2.14", "dest_ip": "10.0.1.5", "dest_port": 443, '
                '"alert": {"signature": "ET POLICY Outdated Windows Flash Version"}}')
        event = parse_eve_line(line)
        assert event.category == EventCategory.GENERIC_TRAFFIC

    def test_blank_line_is_ignored(self):
        assert parse_eve_line("   \n") is None


class TestSyslogAdapter:
    def test_failed_password_is_parsed_as_auth_failure(self):
        line = "Jul 12 08:14:00 srv sshd[10231]: Failed password for invalid user admin from 41.202.219.5 port 51010 ssh2"
        event = parse_auth_line(line, year=2026)
        assert event is not None
        assert event.category == EventCategory.AUTH_FAILURE
        assert event.source_ip == "41.202.219.5"
        assert event.timestamp.year == 2026
        assert event.timestamp.month == 7
        assert event.timestamp.day == 12

    def test_accepted_login_is_ignored(self):
        line = "Jul 12 08:14:16 srv sshd[10236]: Accepted publickey for aalim from 10.0.1.20 port 51200 ssh2"
        assert parse_auth_line(line, year=2026) is None

    def test_unrelated_line_is_ignored(self):
        line = "Jul 12 08:14:16 srv cron[999]: session opened for user root"
        assert parse_auth_line(line, year=2026) is None
