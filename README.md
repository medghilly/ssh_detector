# Détection d'attaques par force brute dans des logs SSH

Outil Python qui analyse un journal d'authentification SSH, détecte les tentatives d'intrusion et produit un rapport HTML pour une équipe de sécurité (SOC). Le projet est entièrement défensif : il analyse des journaux existants, sans aucune connexion réseau.

Mini-projet Python du Master 1 SSII, réalisé par Mohamed Ghelli Elbou Maleck.

## Ce que fait l'outil

1. **Lecture du journal.** Le fichier est lu ligne par ligne par un générateur, sans jamais être chargé en entier. Chaque ligne d'authentification devient un objet `LogEntry` ; les autres lignes sont ignorées et comptées.
2. **Détection.** Trois règles produisent des alertes classées par sévérité :
   - `BruteForceDetector` : au moins N échecs depuis une même IP en T minutes (fenêtre glissante) ;
   - `UserEnumerationDetector` : une même IP essaie au moins K noms d'utilisateur différents ;
   - `CompromiseDetector` : une connexion réussie juste après une série d'échecs (sévérité maximale).
3. **Rapport.** Statistiques (pandas), deux graphiques (matplotlib), empreinte SHA-256 du journal et trois recommandations, réunis dans un seul fichier HTML.

## Installation

Testé avec Python 3.14. Depuis le dossier du projet :

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # Linux, macOS
pip install -r requirements.txt
```

## Utilisation

```bash
python report.py data/SSH_2k.log
python report.py data/SSH_2k.log --threshold 3 --window 30 --users 3
```

| Option | Rôle | Défaut |
|---|---|---|
| `--threshold N` | nombre minimal d'échecs depuis une IP dans la fenêtre | 5 |
| `--window T` | durée de la fenêtre glissante, en minutes (1 à 1440) | 10 |
| `--users K` | nombre minimal de noms d'utilisateur distincts par IP | 5 |
| `--output-dir DOSSIER` | dossier qui reçoit le rapport et les graphiques | `rapport` |

Le rapport est écrit dans `rapport/rapport.html`. Les graphiques y sont intégrés : le fichier s'ouvre seul dans un navigateur.

## Résultats sur `SSH_2k.log` (valeurs par défaut)

- 2000 lignes lues : 634 reconnues, 1366 ignorées.
- 528 échecs d'authentification venant de 23 adresses IP ; 54,2 % viennent de la seule adresse 183.62.140.253.
- 16 alertes : 4 HIGH, 11 MEDIUM, 1 LOW, aucune CRITICAL.
- Empreinte SHA-256 du journal : `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`.

Le rapport obtenu est dans [rapport/rapport.html](rapport/rapport.html).

## Tests et audit de sécurité

```bash
python -m pytest                                      # 62 tests
bandit -c bandit.yaml -r sshdetect report.py tests    # aucune alerte
```

Les deux alertes bandit désactivées sont justifiées dans [docs/audit_bandit.md](docs/audit_bandit.md).

## Organisation

```
sshdetect/        modèles, parser, détecteurs, analyse, empreinte SHA-256
report.py         point d'entrée : ligne de commande et rapport HTML
tests/            tests pytest
data/SSH_2k.log   journal d'exemple
rapport/          rapport HTML produit sur SSH_2k.log et ses graphiques
docs/             note d'analyse critique (PDF), audit bandit et son résultat
```

Choix des seuils, faux positifs et faux négatifs, limites de l'outil et pistes d'amélioration : voir la [note d'analyse critique](docs/note_analyse_critique.pdf).

## Données

`SSH_2k.log` provient du jeu de données SSH de [Loghub](https://github.com/logpai/loghub) : des logs réels et anonymisés d'un serveur exposé à Internet. Le fichier est conservé octet pour octet (voir `.gitattributes`), pour que son empreinte reste celle indiquée dans le rapport.
