# Audit de sécurité du code (bandit)

- **Outil :** bandit 1.9.4, analyseur statique de sécurité pour Python.
- **Commande :** `bandit -c bandit.yaml -r sshdetect report.py tests -f txt -o docs/bandit_rapport.txt`
- **Résultat conservé :** [bandit_rapport.txt](bandit_rapport.txt). Il ne reste **aucune alerte** ; les 2 alertes désactivées sur des lignes précises sont comptées dans ce fichier.

## Alertes du premier passage et leur traitement

Le premier passage, sans configuration, a relevé 61 alertes, toutes de sévérité *Low*.

| Alerte | Nombre | Emplacement | Traitement |
|---|---|---|---|
| B101 `assert_used` | 59 | `tests/` uniquement | Ignorée dans les fichiers de tests par `bandit.yaml` |
| B105 `hardcoded_password_string` | 2 | `sshdetect/models.py`, valeurs de `EventType` | `# nosec B105` sur ces deux lignes seulement |

**B101, justification.** B101 signale que `python -O` supprime les `assert` : un contrôle de sécurité écrit avec `assert` disparaîtrait alors en production. Ce risque ne concerne pas les tests. pytest repose sur `assert` (il réécrit ces instructions pour afficher le détail des échecs), et les tests ne sont pas livrés avec l'outil. L'exclusion se limite aux fichiers `tests/test_*.py`. B101 reste actif sur `sshdetect/` et `report.py`, ce qui a été vérifié sur un fichier contenant un `assert`. Le code de l'outil n'en contient aucun.

**B105, justification.** C'est un faux positif. `"failed_password"` et `"failed_password_invalid_user"` sont les libellés de deux types d'événements. Bandit les prend pour des mots de passe parce que le nom de la constante contient « password ». Le `# nosec` cite la règle B105 : toute autre alerte sur ces lignes resterait signalée.

## Bonnes pratiques appliquées (point 5 de l'étape 3)

- **Aucun secret ni chemin en dur.** Le journal et le dossier de sortie sont passés en argument. La seule valeur par défaut, le dossier relatif `rapport`, se remplace avec `--output-dir`.
- **Ni `eval`, ni `exec`, ni `subprocess`.** Une recherche dans le code ne trouve aucune occurrence. L'outil n'exécute aucune commande externe.
- **Entrées de la ligne de commande validées.** En cas d'erreur, le programme affiche un message clair et s'arrête avec le code 2, sans trace Python :

| Argument | Règle |
|---|---|
| `logfile` | fichier existant |
| `--threshold` | entier ≥ 1 |
| `--window` | entier de 1 à 1440 minutes (une journée) |
| `--users` | entier ≥ 2 (avec 1 seul nom, toute IP serait signalée) |
| `--output-dir` | créé s'il manque ; refusé s'il désigne un fichier |

- **Données du journal traitées comme hostiles.** Le nom d'utilisateur est choisi par l'attaquant : écrit tel quel dans le rapport HTML, un nom comme `<script>alert(1)</script>` s'exécuterait à l'ouverture de la page (faille XSS). Deux protections s'empilent :
  - **Échappement par défaut** (`html.escape`) de toute valeur écrite dans la page. Seuls les fragments HTML construits par le programme lui-même, marqués par la classe `Html`, ne sont pas échappés : on ne peut donc pas oublier d'échapper une donnée.
  - **En-tête `Content-Security-Policy`** qui interdit tout script et toute ressource externe. Même si l'échappement était contourné, le navigateur n'exécuterait rien.

  Deux tests le vérifient : un nom contenant un vrai `<script>` ressort neutralisé, et un tableau échappe ses cellules par défaut.
- **Expressions régulières ancrées** (`fullmatch`) et sans quantificateurs imbriqués : pas de risque de déni de service par expression régulière (ReDoS).
