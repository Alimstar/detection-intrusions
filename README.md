# Détection d’intrusions et analyse de logs

> Prototype de démonstration, entraîné sur du trafic généré.

## Objectif

Analyser des événements de sécurité, déclencher des alertes et les afficher sur un tableau de bord.

## Données

- Formats pris en charge : journaux d’authentification (syslog) et Suricata EVE (JSON).
- Entraînement : trafic normal généré par le code.
- Exemples : dossier `sample_logs/`.

## Méthodes et outils

- Python, Kafka (mode KRaft), FastAPI, Docker Compose
- Moteur de règles (`rules.py`)
- Détection d’anomalies par Isolation Forest (scikit-learn)

## Lancement

Prérequis : Git et Docker Desktop.

```bash
git clone https://github.com/Alimstar/detection-intrusions.git
cd detection-intrusions
docker compose up --build
```

Tableau de bord : http://localhost:8000

## Résultats

Évaluation du module Machine Learning avec `python -m ml.evaluate`, sur données générées :

| Scénario | Résultat |
|---|---|
| Attaques à signature connue (rôle principal des règles) | 1 attaque sur 5 retrouvée par le modèle, 0 faux positif sur le trafic normal |
| Anomalie volumétrique sans signature | Détectée, aucun faux positif signalé |

Le modèle complète le moteur de règles, il ne le remplace pas. Ces résultats, sur de petits scénarios simulés, ne mesurent pas les performances sur un réseau réel.

## Limites

- Le modèle est entraîné sur des données générées : ses performances sur un réseau réel ne sont pas établies.
- Prototype non destiné à la production (Kafka sans chiffrement ni authentification).

## Améliorations prévues

- Évaluer le modèle sur un jeu de données public.
- Sécuriser les échanges et l’accès au tableau de bord.

## Auteur

Abdoul Alim Diallo
