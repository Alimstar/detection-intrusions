# Déploiement conteneurisé

## Persistance des données Kafka

Le broker monte désormais un volume Docker nommé (`kafka_data`) sur `/tmp/kraft-combined-logs`, le répertoire de données par défaut de l'image officielle `apache/kafka` (confirmé par la documentation et plusieurs guides à jour, pas deviné). Les topics, offsets et messages survivent maintenant à un `docker compose down` (sans `-v`) ou un simple redémarrage du conteneur.

**Comment vérifier toi-même que ça fonctionne réellement** (je ne peux pas le tester ici, sans Docker) :
```bash
docker compose up --build
# laisse tourner un moment, le producteur publie ses événements
docker compose down          # SANS -v : le volume doit survivre
docker compose up
```
Puis vérifie dans les logs du service `dashboard` (`docker compose logs dashboard`) que les métriques repartent avec l'historique déjà présent, plutôt qu'à zéro. Si `evenements_analyses` reste à 0 après redémarrage, la persistance ne fonctionne pas comme prévu — dis-le-moi avec le message d'erreur exact plutôt que de supposer que c'est réglé.

```bash
docker compose down -v       # -v supprime aussi le volume, pour repartir de zéro si besoin
```

## Démarrage

```bash
docker compose up --build
```

Cela lance, dans l'ordre :
1. **kafka** — broker Kafka en mode KRaft, avec un healthcheck qui attend qu'il soit réellement prêt.
2. **dashboard** — service FastAPI qui consomme le topic `security-events` en continu (`rules.py` + `alerting.py`, inchangés) et sert une page web temps réel.
3. **producer** — publie le scénario de démonstration (`simulator.py`) sur le topic, puis s'arrête.

**Ouvre http://localhost:8000 dans ton navigateur** pour voir le dashboard se remplir en direct, à mesure que le producteur publie les événements — pas un instantané figé, mais le vrai flux Kafka traité par le moteur de détection.

Les logs texte restent aussi disponibles :
```bash
docker compose logs -f dashboard
```

## Arrêt et nettoyage

```bash
docker compose down -v   # -v supprime aussi le volume de données Kafka
```

## Module ML (phase 2)

Le service `dashboard` charge désormais aussi `ml/model.joblib` (Isolation Forest pré-entraîné) en plus du moteur de règles. Chaque alerte affiche son origine (`règles` ou `ML`) — jamais d'ambiguïté sur ce qui a détecté quoi.

**Résultat honnête de l'évaluation** (`python3 -m ml.evaluate`) :
- Sur des attaques à signature connue (force brute, scan, injection SQL...), le modèle ML n'en retrouve qu'une partie — ce n'est pas son rôle, ces cas sont déjà couverts par `rules.py`.
- Sur une anomalie purement volumétrique (aucune signature, juste un volume de trafic très inhabituel), le modèle la détecte correctement, avec 0 faux positif. C'est le cas d'usage pour lequel ce module apporte une valeur que les règles n'ont pas.
- Constat vérifié expérimentalement (pas supposé) : Isolation Forest ne peut pas apprendre à repérer une catégorie d'événement totalement absente de son entraînement — voir le commentaire dans `ml/features.py` et le test correspondant dans `test_ml.py`.

Pour ré-entraîner le modèle (par exemple avec une base de trafic normal plus représentative) :
```bash
python3 -m ml.train_baseline
python3 -m ml.evaluate
```

## Historique

- `bitnami/kafka:3.7` → `apache/kafka:3.7.0` : les tags gratuits Bitnami ont été retirés de Docker Hub fin 2025.
- `kafka-python` → `kafka-python-ng` : le paquet original n'a plus de release depuis 2020 et casse sur Python 3.12+ (bug jamais corrigé en amont).
- `consumer` (logs texte uniquement) → `dashboard` (API FastAPI + page web temps réel sur le port 8000) : pour visualiser le vrai flux Kafka plutôt qu'un instantané généré manuellement.
- Ajout du module ML (`ml/`) : Isolation Forest entraîné sur une base de trafic normal générée, complémentaire au moteur de règles plutôt que redondant avec lui.
- Ajout de la persistance Kafka (volume `kafka_data` sur `/tmp/kraft-combined-logs`) : les données survivent désormais à un redémarrage du conteneur.

## Limites connues du service dashboard

- Données en mémoire uniquement (perdues au redémarrage du conteneur) — un seul worker uvicorn, pas fait pour la charge de production.
- Aucune authentification sur l'API ni la page — c'est justement ce que couvre la section 6 du document d'architecture (RBAC, MFA, TLS) pour une vraie mise en production.
- CORS ouvert à `*` pour simplifier le développement local ; à restreindre avant tout déploiement au-delà de la machine locale.

## Point d'attention important

**Cette configuration n'a pas pu être testée par `docker compose up` dans l'environnement où elle a été rédigée** (pas de démon Docker disponible ici). Ce qui a été vérifié :

- le round-trip de sérialisation `SecurityEvent.to_dict()` / `from_dict()` (nécessaire pour transiter par Kafka en JSON) ;
- la syntaxe du `docker-compose.yml` (YAML valide, structure des services) ;
- la syntaxe Python de `producer.py` et `consumer_service.py` ;
- les variables d'environnement Kafka KRaft face à plusieurs sources récentes (dont la documentation officielle Apache Kafka et des tutoriels datés de janvier 2026) au moment de l'écriture.

Ce qui n'a **pas** été vérifié : que le broker démarre réellement dans ton environnement, que le healthcheck passe, que producteur et consommateur se connectent effectivement. On avance justement pas à pas avec les erreurs réelles que tu me communiques plutôt qu'en supposant que tout est correct du premier coup — c'est le genre de détail (chemins de scripts internes à l'image, noms de variables) qui varie d'une version à l'autre.

Note aussi : cette configuration ne persiste pas les données Kafka entre redémarrages (pas de volume monté) — c'est volontaire pour un usage de démonstration, mais à corriger avant tout usage prolongé.

## Pour aller plus loin

- Remplacer `producer.py` par un vrai connecteur (Suricata configuré pour publier sur Kafka, ou un connecteur Filebeat/Vector) sans toucher au consommateur.
- Ajouter un service `grafana` + `influxdb` au `docker-compose.yml` pour brancher le dashboard maquetté plus tôt sur les vraies alertes.
- Passer les identifiants (aucun ici en PLAINTEXT local) par un `.env` non commité dès qu'il y a la moindre authentification à configurer.
