"""
Service API + dashboard temps reel, alimente par le VRAI flux Kafka.

Contrairement a l'export precedent (dashboard_data.json, genere une
fois en memoire), ce service tourne en continu : un thread de fond
consomme le topic 'security-events' via rules.py + alerting.py
(inchanges), et une API + une page HTML permettent de visualiser ce
flux en direct depuis un navigateur, sur http://localhost:8000.

C'est la brique "API FastAPI" prevue dans le document d'architecture
(section 4.4), en version simplifiee : donnees en memoire plutot que
persistees en base, pas encore d'authentification. Suffisant pour la
demonstration, a durcir avant tout usage en production (cf. section 6
du document d'architecture : RBAC, MFA, TLS).
"""
from __future__ import annotations
import json
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from kafka import KafkaConsumer

from schema import SecurityEvent, Severity
from rules import RuleEngine
from alerting import AlertDispatcher, SEVERITY_RANK
from ml.anomaly_detector import MLAnomalyEngine

BOOTSTRAP_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = os.environ.get("KAFKA_TOPIC", "security-events")
GROUP_ID = os.environ.get("KAFKA_GROUP_ID", "ids-dashboard")

app = FastAPI(title="IDS - tableau de bord temps reel")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_lock = threading.Lock()
_state = {
    "events_analyzed": 0,
    "notifications": deque(maxlen=200),
    "events_by_source": defaultdict(int),
    "engine_alerts_by_source": defaultdict(list),
}


def _consume_loop() -> None:
    """Tourne indefiniment dans un thread de fond. Reessaie la connexion
    au broker plutot que de planter si Kafka n'est pas encore pret."""
    engine = RuleEngine()
    dispatcher = AlertDispatcher()
    try:
        ml_engine = MLAnomalyEngine()
        print("[dashboard] moteur ML charge (ml/model.joblib)")
    except Exception as exc:  # noqa: BLE001
        ml_engine = None
        print(f"[dashboard] moteur ML indisponible ({exc}) - detection par regles uniquement")

    last_flush = time.time()

    while True:
        try:
            consumer = KafkaConsumer(
                TOPIC,
                bootstrap_servers=BOOTSTRAP_SERVERS,
                group_id=GROUP_ID,
                auto_offset_reset="earliest",
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                consumer_timeout_ms=5000,  # revient periodiquement pour purger les fenetres ML
            )
            print(f"[dashboard] en ecoute sur '{TOPIC}' ({BOOTSTRAP_SERVERS})...")
            while True:
                for message in consumer:
                    event = SecurityEvent.from_dict(message.value)
                    _handle_event(event, engine, dispatcher, ml_engine)

                # le flux Kafka ne s'arrete jamais : on purge les fenetres ML
                # ouvertes depuis trop longtemps toutes les ~60s, sinon une
                # fenetre n'est jamais notee tant qu'un nouvel evenement de
                # la meme IP n'arrive pas (voir ml/anomaly_detector.py)
                if ml_engine is not None and time.time() - last_flush > 60:
                    for alert in ml_engine.flush():
                        _dispatch_and_log(alert, dispatcher)
                    last_flush = time.time()
        except Exception as exc:  # noqa: BLE001 - on veut survivre a toute erreur reseau
            print(f"[dashboard] connexion Kafka indisponible ({exc}), nouvelle tentative dans 5s...")
            time.sleep(5)


def _handle_event(event: SecurityEvent, engine: RuleEngine, dispatcher: AlertDispatcher, ml_engine) -> None:
    with _lock:
        _state["events_analyzed"] += 1
        _state["events_by_source"][event.source_ip] += 1

    for alert in engine.process(event):
        _dispatch_and_log(alert, dispatcher)

    if ml_engine is not None:
        for alert in ml_engine.process(event):
            _dispatch_and_log(alert, dispatcher)


def _dispatch_and_log(alert, dispatcher: AlertDispatcher) -> None:
    with _lock:
        _state["engine_alerts_by_source"][alert.source_ip].append(alert)
    notification = dispatcher.dispatch(alert)
    if notification is not None:
        with _lock:
            _state["notifications"].append(notification)
    status = "envoyee" if notification else "supprimee (cooldown)"
    print(f"[{alert.severity.value.upper():8s}] [{alert.engine:18s}] {alert.rule_name:30s} "
          f"src={alert.source_ip:16s} -> {status}")


# demarre au chargement du module (un seul worker attendu pour ce prototype)
threading.Thread(target=_consume_loop, daemon=True).start()


@app.get("/api/metrics")
def get_metrics():
    with _lock:
        notifications = list(_state["notifications"])
        events_analyzed = _state["events_analyzed"]
    return {
        "alertes_critiques": sum(1 for n in notifications if n.alert.severity == Severity.CRITICAL),
        "alertes_totales": len(notifications),
        "ip_distinctes": len({n.alert.source_ip for n in notifications}),
        "evenements_analyses": events_analyzed,
    }


_SEV_COLOR = {Severity.CRITICAL: "red", Severity.HIGH: "amber", Severity.MEDIUM: "gray", Severity.LOW: "gray"}


@app.get("/api/alerts")
def get_alerts():
    with _lock:
        notifications = list(_state["notifications"])
    return [{
        "sev": n.alert.severity.value,
        "title": ("[Escalade] " if n.is_escalation else "") + n.alert.description,
        "src": n.alert.source_ip,
        "time": n.alert.triggered_at.strftime("%H:%M:%S"),
        "color": _SEV_COLOR[n.alert.severity],
        "engine": n.alert.engine,
    } for n in reversed(notifications)]


@app.get("/api/sources")
def get_sources():
    with _lock:
        alerts_by_source = {k: list(v) for k, v in _state["engine_alerts_by_source"].items()}
        events_by_source = dict(_state["events_by_source"])

    sources = []
    for ip, alerts in alerts_by_source.items():
        if not alerts:
            continue
        top_alert = max(alerts, key=lambda a: SEVERITY_RANK[a.severity])
        sources.append({
            "ip": ip,
            "rule": top_alert.rule_name,
            "engine": top_alert.engine,
            "attempts": events_by_source.get(ip, len(alerts)),
            "max_severity": top_alert.severity.value,
            "status": "Bloquée" if top_alert.severity == Severity.CRITICAL else "Surveillée",
            "tone": "danger" if top_alert.severity == Severity.CRITICAL else "warning",
        })
    sources.sort(key=lambda s: -s["attempts"])
    return sources


@app.get("/", response_class=HTMLResponse)
def index():
    return DASHBOARD_HTML


DASHBOARD_HTML = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>IDS - tableau de bord temps reel</title>
<style>
  :root {
    --ink: #2c2c2a; --muted: #6b6a65; --line: #e4e2da; --bg: #faf9f5;
    --card: #ffffff; --red: #c0392b; --red-bg: #fbeae7;
    --amber: #b7791f; --amber-bg: #fdf3e0; --gray-bg: #f0efe9;
    --danger-badge-bg:#fbeae7; --warning-badge-bg:#fdf3e0;
  }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--ink); margin: 0; padding: 2rem; }
  .wrap { max-width: 960px; margin: 0 auto; }
  h1 { font-size: 20px; font-weight: 600; margin: 0 0 2px; }
  .subtitle { font-size: 13px; color: var(--muted); margin: 0 0 24px; }
  .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .metric { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px; }
  .metric .label { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .metric .value { font-size: 26px; font-weight: 600; }
  .metric .value.danger { color: var(--red); }
  .section-title { font-size: 15px; font-weight: 600; margin: 0 0 10px; }
  .filters { display: flex; gap: 6px; margin-bottom: 10px; }
  .filters button { font-size: 12px; padding: 4px 10px; border-radius: 6px; border: 1px solid var(--line); background: var(--card); cursor: pointer; }
  .filters button.active { background: var(--ink); color: white; border-color: var(--ink); }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; margin-bottom: 24px; }
  .alert-row { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border-bottom: 1px solid var(--line); font-size: 13px; }
  .alert-row:last-child { border-bottom: none; }
  .dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .dot.red { background: var(--red); } .dot.amber { background: var(--amber); } .dot.gray { background: #a8a69c; }
  .alert-title { flex: 1; }
  .alert-src { font-family: ui-monospace, monospace; color: var(--muted); font-size: 12px; }
  .alert-time { color: var(--muted); font-size: 12px; min-width: 64px; text-align: right; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; padding: 10px 14px; color: var(--muted); font-weight: 500; border-bottom: 1px solid var(--line); }
  td { padding: 10px 14px; border-bottom: 1px solid var(--line); }
  tr:last-child td { border-bottom: none; }
  .badge { font-size: 12px; padding: 2px 8px; border-radius: 6px; }
  .badge.danger { background: var(--danger-badge-bg); color: var(--red); }
  .badge.warning { background: var(--warning-badge-bg); color: var(--amber); }
  .badge.engine { background: var(--gray-bg); color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.02em; }
  .empty { padding: 20px; text-align: center; color: var(--muted); font-size: 13px; }
  .live-dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: #2e9e5b; margin-right: 6px; animation: pulse 1.6s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.3; } }
</style>
</head>
<body>
<div class="wrap">
  <h1><span class="live-dot"></span>Centre de détection d'intrusion — flux en direct</h1>
  <p class="subtitle">Consomme réellement le topic Kafka <code>security-events</code> · rafraîchi toutes les 3 secondes</p>

  <div class="metrics" id="metrics"></div>

  <p class="section-title">Flux d'alertes (post-dédoublonnage)</p>
  <div class="filters" id="filters"></div>
  <div class="card" id="alertList"></div>

  <p class="section-title">Sources</p>
  <div class="card">
    <table>
      <thead><tr><th>IP source</th><th>Règle déclenchée</th><th style="text-align:right">Événements</th><th>Sévérité max</th><th style="text-align:right">Statut</th></tr></thead>
      <tbody id="sourcesBody"></tbody>
    </table>
  </div>
</div>

<script>
let activeFilter = 'toutes';
let latestAlerts = [];

function renderMetrics(m) {
  const items = [
    { label: 'Alertes critiques', value: m.alertes_critiques, danger: true },
    { label: 'Alertes envoyées', value: m.alertes_totales },
    { label: 'IP sources distinctes', value: m.ip_distinctes },
    { label: 'Événements analysés', value: m.evenements_analyses },
  ];
  document.getElementById('metrics').innerHTML = items.map(i => `
    <div class="metric"><div class="label">${i.label}</div><div class="value ${i.danger ? 'danger' : ''}">${i.value}</div></div>
  `).join('');
}

function renderFilters() {
  const defs = ['toutes', 'critique', 'haute', 'moyenne', 'basse'];
  document.getElementById('filters').innerHTML = defs.map(f => `
    <button class="${activeFilter === f ? 'active' : ''}" onclick="setFilter('${f}')">${f}</button>
  `).join('');
}
function setFilter(f) { activeFilter = f; renderFilters(); renderAlerts(); }

function renderAlerts() {
  const filtered = activeFilter === 'toutes' ? latestAlerts : latestAlerts.filter(a => a.sev === activeFilter);
  const html = filtered.map(a => `
    <div class="alert-row">
      <span class="dot ${a.color}"></span>
      <span class="alert-title">${a.title}</span>
      <span class="badge engine">${a.engine === 'ml_isolation_forest' ? 'ML' : 'règles'}</span>
      <span class="alert-src">${a.src}</span>
      <span class="alert-time">${a.time}</span>
    </div>
  `).join('');
  document.getElementById('alertList').innerHTML = html || '<div class="empty">Aucune alerte pour le moment — en attente d\\'événements sur Kafka.</div>';
}

function renderSources(sources) {
  document.getElementById('sourcesBody').innerHTML = sources.map(s => `
    <tr>
      <td style="font-family: ui-monospace, monospace; font-size: 12px;">${s.ip}</td>
      <td>${s.rule}</td>
      <td style="text-align:right">${s.attempts}</td>
      <td style="text-transform:capitalize">${s.max_severity}</td>
      <td style="text-align:right"><span class="badge ${s.tone}">${s.status}</span></td>
    </tr>
  `).join('') || '<tr><td class="empty" colspan="5">Aucune source détectée pour le moment.</td></tr>';
}

async function refresh() {
  try {
    const [metrics, alerts, sources] = await Promise.all([
      fetch('/api/metrics').then(r => r.json()),
      fetch('/api/alerts').then(r => r.json()),
      fetch('/api/sources').then(r => r.json()),
    ]);
    renderMetrics(metrics);
    latestAlerts = alerts;
    renderAlerts();
    renderSources(sources);
  } catch (e) {
    console.error('Erreur de rafraichissement', e);
  }
}

renderFilters();
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>"""
