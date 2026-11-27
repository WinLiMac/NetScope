# NetScope

**NetScope** est un outil open source d'analyse et de surveillance du réseau local, conçu pour fonctionner **en local sur Windows**. Il combine une API **FastAPI**, une interface web sombre en HTML/CSS/JavaScript natif et une base **SQLite** pour l'historique.

> Le logiciel n'utilise **aucune donnée simulée** : chaque appareil affiché provient d'une réponse ICMP réelle, de la table ARP système ou d'une interface locale. Les compteurs de trafic et les connexions sont lus directement dans le système d'exploitation.

---

## Fonctionnalités

| Fonctionnalité | Source réelle des données |
|---|---|
| Découverte des appareils | Balayage ICMP (echo request) + table ARP/ND du système + interfaces locales |
| Adresses IP et MAC | Réponses ICMP et table ARP (MAC résolu par le pile réseau Windows) |
| Noms d'hôtes | Résolution inverse DNS (`gethostbyaddr`), meilleur effort |
| Fabricants | Correspondance OUI à partir du préfixe MAC (liste incluse + registre IEEE importable) |
| Protocoles / services | Ports réellement utilisés par les sockets TCP/UDP (`netstat -ano`) |
| Statistiques de trafic | `Get-NetAdapterStatistics` (fallback `netstat -e`), échantillonnés sur un intervalle |
| Carte interactive | Graphe construit à partir de la passerelle, des appareils ARP et des connexions observées entre eux |
| Historique | Toutes les analyses, observations, connexions et mesures sont enregistrées dans SQLite |
| Nouveaux appareils | Comparaison de chaque MAC (ou IP si MAC indisponible) avec les analyses précédentes |
| Rapports | Export HTML autonome et JSON complet pour chaque analyse |

### Ce que NetScope ne fait pas

- Il n'injecte aucun paquet autre que des echo requests ICMP standards.
- Il ne fait **pas** d'inspection de paquets (pas de Npcap/WinPcap) : la répartition « protocoles » est déduite des **ports des connexions actives**, pas du contenu des paquets.
- Il ne devine jamais un nom, un MAC ou un fabricant : une information indisponible est affichée comme « — ».
- Un appareil qui bloque l'ICMP et qui n'est pas dans la table ARP peut ne pas apparaître. C'est une limite de la découverte passive/ICMP, pas une donnée inventée.

---

## Sécurité et périmètre autorisé

NetScope est volontairement restrictif :

1. Le serveur écoute par défaut sur **`127.0.0.1` uniquement** (`config.json` → `host`).
2. Par défaut, seuls les **sous-réseaux des interfaces réseau locales** détectées sont autorisés ; ils sont recalculés à chaque analyse.
3. Toute cible fournie à l'API doit être un **sous-réseau (CIDR)** contenu dans cette liste ou dans `allowed_networks` configuré explicitement. Sinon l'analyse est refusée avec `403 network_not_allowed`.
4. `allow_private_only: true` interdit les plages publiques (sauf link-local `169.254.0.0/16`). Le désactiver est explicitement à vos risques.
5. Le nombre d'adresses par analyse est plafonné (`max_hosts_per_scan`, 512 par défaut) et le nombre de threads est limité.
6. Aucun appel réseau sortant n'est effectué automatiquement. **Seul** l'import manuel du registre IEEE OUI contacte `standards-oui.ieee.org`, après confirmation explicite dans l'interface.

N'utilisez cet outil que sur des réseaux que vous possédez ou pour lesquels vous avez une autorisation écrite.

---

## Installation sur Windows

### Prérequis

- Windows 10/11
- Python **3.10 ou supérieur** (https://www.python.org/downloads/ — cocher « Add Python to PATH »)
- Aucun pilote spécial (pas de Npcap nécessaire)

### Installation manuelle

Ouvrez PowerShell dans le dossier du projet :

```powershell
cd NetScope
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Si l'exécution des scripts PowerShell est bloquée :

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### Installation rapide

Double-cliquez sur **`run.bat`** : il crée l'environnement virtuel, installe les dépendances, ouvre le navigateur et démarre le serveur.

### Démarrage

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8765
```

Ouvrez ensuite **http://127.0.0.1:8765/**. La documentation de l'API est disponible sur **http://127.0.0.1:8765/docs**.

### Arrêt

`Ctrl+C` dans le terminal.

---

## Première analyse

1. L'onglet **Tableau de bord** affiche le réseau autorisé détecté automatiquement (IP + passerelle).
2. Cliquez sur **Lancer une analyse**. Une seule analyse peut tourner à la fois ; la progression est affichée en direct.
3. Consultez :
   - **Appareils** : IP, MAC, hôte, fabricant, méthode de détection, RTT ; cliquez sur une ligne pour l'historique de l'appareil ;
   - **Trafic & protocoles** : compteurs en direct, services, transport, états des connexions et hôtes distants ;
   - **Topologie** : carte SVG interactive (glisser les nœuds, molette pour zoomer, clic pour inspecter) ;
   - **Historique** : toutes les analyses, avec suppression et accès aux rapports ;
   - **Rapports** : aperçu ou téléchargement HTML/JSON.
4. Les **Paramètres** permettent de limiter explicitement le périmètre, ajuster les timeouts, et importer la base OUI IEEE complète pour une meilleure identification des fabricants.

> La liste OUI fournie est volontairement partielle afin de rester vérifiable. Le bouton **Importer la base IEEE OUI** télécharge le registre officiel (~30 000 entrées) ; l'interface indique toujours la source utilisée (`seed_partial` ou `ieee`).

---

## Configuration

Copiez `config.example.json` vers `config.json` puis modifiez les valeurs souhaitées, ou utilisez l'onglet Paramètres de l'interface (qui écrit ce fichier).

| Clé | Défaut | Description |
|---|---|---|
| `host` | `127.0.0.1` | Adresse d'écoute (ne pas exposer sur Internet) |
| `port` | `8765` | Port HTTP local |
| `allowed_networks` | `[]` | CIDR autorisés en plus ; vide = interfaces locales |
| `allow_private_only` | `true` | Refuse les plages non privées |
| `max_hosts_per_scan` | `512` | Nombre maximal d'adresses par analyse |
| `ping_timeout_ms` | `800` | Attente maximale d'une réponse ICMP |
| `max_workers` | `32` | Concurrence du balayage |
| `resolve_hostnames` | `true` | Reverse DNS |
| `hostname_timeout_s` | `1.5` | Budget de résolution des noms |
| `traffic_sample_ms` | `1000` | Intervalle entre deux lectures des compteurs |
| `max_connections_stored` | `500` | Connexions conservées par analyse |

Exemple pour n'autoriser que votre réseau :

```json
{
  "allowed_networks": ["192.168.1.0/24"]
}
```

---

## API HTTP

| Méthode | Route | Description |
|---|---|---|
| `GET` | `/api/health` | État du service, version, source OUI |
| `GET` | `/api/network` | Interfaces, réseaux détectés/autorisés, passerelle |
| `GET` / `PUT` | `/api/config` | Lecture / mise à jour de la configuration |
| `GET` | `/api/oui/status` | État de la base OUI |
| `POST` | `/api/oui/update` | Import IEEE (corps : `{"confirm": true}`) |
| `POST` | `/api/scans` | Démarrer une analyse ( corps optionnel : `target`, `timeout_ms`, …) |
| `GET` | `/api/scans/status` | Progression de l'analyse en cours |
| `POST` | `/api/scans/cancel` | Demander l'annulation |
| `GET` | `/api/scans` | Liste des analyses + statistiques |
| `GET` | `/api/scans/{id}` | Détail complet d'une analyse |
| `GET` | `/api/scans/{id}/topology` | Nœuds et liaisons du graphe |
| `DELETE` | `/api/scans/{id}` | Supprimer une analyse |
| `GET` | `/api/devices` | Dernier état connu de chaque appareil |
| `GET` | `/api/devices/{clé}/history` | Observations d'un appareil |
| `GET` | `/api/stats` | Compteurs globaux |
| `GET` | `/api/traffic` | Mesure de trafic et connexions en direct |
| `GET` | `/api/traffic/history?scan_id=…` | Mesures enregistrées |
| `GET` | `/api/scans/{id}/report/json` | Rapport JSON |
| `GET` | `/api/scans/{id}/report/html` | Rapport HTML (ajouter `?download=1`) |

Exemple :

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8765/api/scans `
  -ContentType application/json -Body '{"target":"192.168.1.0/24"}'
```

---

## Architecture

```
NetScope/
├── app/
│   ├── main.py              # application FastAPI, routes statiques
│   ├── config.py            # configuration + validation du périmètre autorisé
│   ├── database.py          # schéma et accès SQLite
│   ├── errors.py            # erreurs applicatives et handlers JSON
│   ├── logging_conf.py      # journal rotatif dans data/netscope.log
│   ├── models.py            # modèles Pydantic
│   ├── oui.py               # résolution OUI + import IEEE explicite
│   ├── state.py             # singletons (configuration, gestionnaire d'analyses)
│   ├── routers/             # endpoints HTTP par domaine
│   ├── scanners/            # hosts.py (ICMP/ARP/DNS) et traffic.py (compteurs/sockets)
│   └── services/            # scan_service.py, topology.py, report_service.py
├── static/
│   ├── index.html           # interface monopage
│   ├── css/style.css        # thème sombre, animations discrètes
│   └── js/                  # app.js, charts.js, topology.js
├── data/
│   ├── oui_seed.csv         # préfixes OUI vérifiables (liste partielle)
│   ├── netscope.db          # créé au premier lancement
│   └── netscope.log         # créé au premier lancement
├── tests/test_core.py
├── config.example.json
├── requirements.txt
├── run.bat
└── README.md
```

Schéma SQLite : `scans`, `devices`, `observations`, `traffic_snapshots`, `connections`. Les suppressions d'analyses cascadent sur les tables liées.

---

## Tests

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Les tests couvrent l'analyse des sorties système (`arp -a`, `netstat`), le contrôle d'autorisation des CIDR, la résolution OUI et l'échappement HTML des rapports.

---

## Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| « Réseau non autorisé » | Le CIDR n'est pas contenu dans les réseaux locaux ou dans `allowed_networks` | Ajoutez le CIDR autorisé dans Paramètres |
| Peu d'appareils détectés | Pare-feu hôte bloquant l'ICMP ou table ARP vide | Augmentez `ping_timeout_ms` ; effectuez une analyse après un trafic réseau normal |
| MAC affiché « — » | Hôte hors du segment L2 ou ARP non résolu | Normal pour un routage inter-sous-réseaux |
| Fabricant « — » | Préfixe absent de la liste incluse | Importez la base IEEE OUI depuis Paramètres |
| Compteurs indisponibles | Cmdlets PowerShell absentes | Le fallback `netstat -e` est utilisé automatiquement ; sinon vérifiez les droits d'accès |
| Noms d'hôtes « — » | Reverse DNS non configuré | Attendu sur la plupart des réseaux domestiques |

Les erreurs détaillées sont journalisées dans `data/netscope.log`.

---

## Licence

MIT — voir [LICENSE](LICENSE). Utilisation responsable et uniquement sur des réseaux autorisés.
